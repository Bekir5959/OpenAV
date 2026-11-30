// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! LLM providers behind one trait (D-187). No provider is ever given tools, function calling,
//! URLs to fetch or anything executable: one request with the fixed instructions and the fenced
//! evidence, one bounded answer text back.
//!
//! - [`AnthropicProvider`]: the Claude Messages API (`POST {endpoint}/v1/messages`, headers
//!   `x-api-key`, `anthropic-version: 2026-10-21`), default model `claude-opus-5-5` with effort
//!   `low` (a short classification task), structured output through `output_config.format`
//!   (JSON schema of the answer), and the server-side refusal fallback (`fallbacks: "default"`,
//!   beta `server-side-fallback-2026-07-01`) unless disabled. A `stop_reason` of `refusal` or
//!   `max_tokens` is reported as such and never parsed as a vote.
//! - [`OpenAiCompatibleProvider`]: an OpenAI-compatible chat-completions endpoint
//!   (`POST {endpoint}/v1/chat/completions`), e.g. a local model server on loopback so the
//!   evidence never leaves the machine.
//!
//! Provider envelopes are untrusted and parsed with bounded sizes (fuzz target
//! `llm_response_parse`).

use std::fmt;
use std::time::Duration;

use av_remote::endpoint::Endpoint;
use av_remote::http::{Header, HttpError, HttpLimits, HttpTransport, Request};
use av_remote::secret::Secret;
use serde::Deserialize;
use serde_json::json;

use crate::prompt::{Prompt, answer_schema};
use crate::vote::MAX_ANSWER_BYTES;

/// Largest provider envelope accepted.
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;
/// API version header value of the Anthropic provider.
pub const ANTHROPIC_VERSION: &str = "2026-10-21";
/// Default model of the Anthropic provider.
pub const DEFAULT_ANTHROPIC_MODEL: &str = "claude-opus-5-5";
/// Beta header value enabling server-side refusal fallbacks.
pub const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

/// Why a provider gave no answer text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// Transport failure (including timeouts).
    Http(HttpError),
    /// Non-2xx status.
    Status(u16),
    /// The model declined (`stop_reason: refusal`).
    Refused,
    /// The answer was cut off (`max_tokens` / `length`).
    Truncated,
    /// The envelope is not what the API documents (message).
    Envelope(String),
    /// The request could not be built.
    Request(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(e) => write!(f, "LLM request failed: {e}"),
            Self::Status(s) => write!(f, "LLM provider answered HTTP {s}"),
            Self::Refused => f.write_str("the model declined to answer (refusal)"),
            Self::Truncated => f.write_str("the model's answer was cut off"),
            Self::Envelope(e) => write!(f, "unexpected LLM provider answer: {e}"),
            Self::Request(e) => write!(f, "cannot build the LLM request: {e}"),
        }
    }
}

impl std::error::Error for ProviderError {}

impl ProviderError {
    /// Whether this was a timeout.
    #[must_use]
    pub const fn is_timeout(&self) -> bool {
        matches!(self, Self::Http(HttpError::Timeout))
    }
}

/// One completion: the fixed instructions plus the fenced evidence in, untrusted text out.
pub trait LlmProvider {
    /// The model name (for the log).
    fn model(&self) -> &str;
    /// The endpoint (for consent and the log).
    fn endpoint(&self) -> &Endpoint;
    /// Sends the prompt and returns the model's answer text (at most
    /// [`crate::vote::MAX_ANSWER_BYTES`]).
    ///
    /// # Errors
    /// See [`ProviderError`].
    fn complete(&self, prompt: &Prompt) -> Result<String, ProviderError>;
}

fn limits(timeout: Duration) -> HttpLimits {
    HttpLimits {
        timeout,
        max_body_bytes: MAX_ENVELOPE_BYTES,
        ..HttpLimits::default()
    }
}

fn send(
    transport: &dyn HttpTransport,
    endpoint: &Endpoint,
    path: &str,
    headers: Vec<Header>,
    body: &serde_json::Value,
    timeout: Duration,
) -> Result<Vec<u8>, ProviderError> {
    let body = serde_json::to_vec(body).map_err(|e| ProviderError::Request(e.to_string()))?;
    let req = Request::post(endpoint.request_path(path), headers, body);
    let resp = transport
        .send(endpoint, &req, &limits(timeout))
        .map_err(ProviderError::Http)?;
    if !resp.is_success() {
        return Err(ProviderError::Status(resp.status));
    }
    Ok(resp.body)
}

fn bounded(text: String) -> Result<String, ProviderError> {
    if text.len() > MAX_ANSWER_BYTES {
        Err(ProviderError::Envelope(format!(
            "answer longer than {MAX_ANSWER_BYTES} bytes"
        )))
    } else {
        Ok(text)
    }
}

/// Extracts the answer text from a Messages API response body.
///
/// # Errors
/// [`ProviderError::Refused`], [`ProviderError::Truncated`] or [`ProviderError::Envelope`].
pub fn parse_anthropic(body: &[u8]) -> Result<String, ProviderError> {
    #[derive(Deserialize)]
    struct Block {
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        text: Option<String>,
    }
    #[derive(Deserialize)]
    struct Msg {
        #[serde(default)]
        content: Vec<Block>,
        #[serde(default)]
        stop_reason: Option<String>,
    }
    if body.len() > MAX_ENVELOPE_BYTES {
        return Err(ProviderError::Envelope("envelope too large".to_string()));
    }
    let msg: Msg =
        serde_json::from_slice(body).map_err(|e| ProviderError::Envelope(e.to_string()))?;
    match msg.stop_reason.as_deref() {
        Some("refusal") => return Err(ProviderError::Refused),
        Some("max_tokens") => return Err(ProviderError::Truncated),
        Some("end_turn" | "stop_sequence") => {}
        other => {
            return Err(ProviderError::Envelope(format!(
                "unexpected stop_reason {:?}",
                other.map(|s| s.chars().take(32).collect::<String>())
            )));
        }
    }
    // Only text blocks are the answer; thinking and fallback blocks are ignored. Tools are never
    // offered, so a tool_use block is an envelope error.
    let mut text = String::new();
    for b in msg.content {
        match b.kind.as_str() {
            "text" => {
                let t = b.text.unwrap_or_default();
                if text.len().saturating_add(t.len()) > MAX_ANSWER_BYTES {
                    return Err(ProviderError::Envelope(format!(
                        "answer longer than {MAX_ANSWER_BYTES} bytes"
                    )));
                }
                text.push_str(&t);
            }
            "tool_use" | "server_tool_use" => {
                return Err(ProviderError::Envelope("unexpected tool use".to_string()));
            }
            _ => {}
        }
    }
    if text.trim().is_empty() {
        return Err(ProviderError::Envelope("no text in the answer".to_string()));
    }
    bounded(text)
}

/// Extracts the answer text from a chat-completions response body.
///
/// # Errors
/// [`ProviderError::Refused`], [`ProviderError::Truncated`] or [`ProviderError::Envelope`].
pub fn parse_openai(body: &[u8]) -> Result<String, ProviderError> {
    #[derive(Deserialize)]
    struct Message {
        #[serde(default)]
        content: Option<String>,
        #[serde(default)]
        refusal: Option<String>,
        #[serde(default)]
        tool_calls: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct Choice {
        message: Message,
        #[serde(default)]
        finish_reason: Option<String>,
    }
    #[derive(Deserialize)]
    struct Completion {
        choices: Vec<Choice>,
    }
    if body.len() > MAX_ENVELOPE_BYTES {
        return Err(ProviderError::Envelope("envelope too large".to_string()));
    }
    let c: Completion =
        serde_json::from_slice(body).map_err(|e| ProviderError::Envelope(e.to_string()))?;
    let [choice] = c.choices.as_slice() else {
        return Err(ProviderError::Envelope(format!(
            "expected one choice, got {}",
            c.choices.len()
        )));
    };
    if choice
        .message
        .refusal
        .as_deref()
        .is_some_and(|r| !r.is_empty())
    {
        return Err(ProviderError::Refused);
    }
    if choice
        .message
        .tool_calls
        .as_ref()
        .is_some_and(|t| !t.is_null() && t.as_array().is_none_or(|a| !a.is_empty()))
    {
        return Err(ProviderError::Envelope("unexpected tool call".to_string()));
    }
    match choice.finish_reason.as_deref() {
        Some("length") => return Err(ProviderError::Truncated),
        Some("content_filter") => return Err(ProviderError::Refused),
        _ => {}
    }
    let text = choice.message.content.clone().unwrap_or_default();
    if text.trim().is_empty() {
        return Err(ProviderError::Envelope("no text in the answer".to_string()));
    }
    bounded(text)
}

/// The Claude Messages API provider.
pub struct AnthropicProvider<'a> {
    /// API base (`https://api.anthropic.com`).
    pub endpoint: Endpoint,
    /// API key.
    pub key: Secret,
    /// Model id.
    pub model: String,
    /// Output token cap (includes adaptive thinking).
    pub max_tokens: u32,
    /// `output_config.effort`.
    pub effort: String,
    /// Send `fallbacks: "default"` with its beta header.
    pub fallbacks: bool,
    /// Request timeout.
    pub timeout: Duration,
    /// Transport.
    pub transport: &'a dyn HttpTransport,
}

impl fmt::Debug for AnthropicProvider<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnthropicProvider")
            .field("endpoint", &self.endpoint.to_string())
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl AnthropicProvider<'_> {
    /// The request body for `prompt`.
    #[must_use]
    pub fn request_body(&self, prompt: &Prompt) -> serde_json::Value {
        let mut body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": prompt.system,
            "messages": [{ "role": "user", "content": prompt.user }],
            "output_config": {
                "effort": self.effort,
                "format": { "type": "json_schema", "schema": answer_schema() }
            }
        });
        if self.fallbacks
            && let Some(o) = body.as_object_mut()
        {
            o.insert("fallbacks".to_string(), json!("default"));
        }
        body
    }
}

impl LlmProvider for AnthropicProvider<'_> {
    fn model(&self) -> &str {
        &self.model
    }
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    fn complete(&self, prompt: &Prompt) -> Result<String, ProviderError> {
        let mut headers = vec![
            Header::new("Content-Type", "application/json"),
            Header::secret("x-api-key", self.key.expose()),
            Header::new("anthropic-version", ANTHROPIC_VERSION),
        ];
        if self.fallbacks {
            headers.push(Header::new("anthropic-beta", FALLBACK_BETA));
        }
        let body = send(
            self.transport,
            &self.endpoint,
            "/v1/messages",
            headers,
            &self.request_body(prompt),
            self.timeout,
        )?;
        parse_anthropic(&body)
    }
}

/// An OpenAI-compatible chat-completions provider.
pub struct OpenAiCompatibleProvider<'a> {
    /// API base (e.g. `http://127.0.0.1:11434`).
    pub endpoint: Endpoint,
    /// Bearer key, if the server needs one.
    pub key: Option<Secret>,
    /// Model name.
    pub model: String,
    /// Output token cap.
    pub max_tokens: u32,
    /// Request timeout.
    pub timeout: Duration,
    /// Transport.
    pub transport: &'a dyn HttpTransport,
}

impl fmt::Debug for OpenAiCompatibleProvider<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatibleProvider")
            .field("endpoint", &self.endpoint.to_string())
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatibleProvider<'_> {
    /// The request body for `prompt`.
    #[must_use]
    pub fn request_body(&self, prompt: &Prompt) -> serde_json::Value {
        json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": 0,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": prompt.system },
                { "role": "user", "content": prompt.user }
            ]
        })
    }
}

impl LlmProvider for OpenAiCompatibleProvider<'_> {
    fn model(&self) -> &str {
        &self.model
    }
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    fn complete(&self, prompt: &Prompt) -> Result<String, ProviderError> {
        let mut headers = vec![Header::new("Content-Type", "application/json")];
        if let Some(k) = &self.key {
            headers.push(Header::secret(
                "Authorization",
                &format!("Bearer {}", k.expose()),
            ));
        }
        let body = send(
            self.transport,
            &self.endpoint,
            "/v1/chat/completions",
            headers,
            &self.request_body(prompt),
            self.timeout,
        )?;
        parse_openai(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anthropic_envelopes() {
        let ok = br#"{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"thinking","thinking":""},{"type":"text","text":"{\"a\":"},{"type":"text","text":"1}"}],"stop_reason":"end_turn","usage":{}}"#;
        assert_eq!(parse_anthropic(ok).unwrap(), "{\"a\":1}");
        assert_eq!(
            parse_anthropic(br#"{"content":[],"stop_reason":"refusal"}"#),
            Err(ProviderError::Refused)
        );
        assert_eq!(
            parse_anthropic(
                br#"{"content":[{"type":"text","text":"{"}],"stop_reason":"max_tokens"}"#
            ),
            Err(ProviderError::Truncated)
        );
        for bad in [
            &br#"{"content":[{"type":"tool_use","id":"x","name":"bash","input":{}}],"stop_reason":"tool_use"}"#[..],
            br#"{"content":[{"type":"text","text":"   "}],"stop_reason":"end_turn"}"#,
            br#"{"content":[{"type":"text","text":"x"}],"stop_reason":"weird"}"#,
            br#"{"type":"error","error":{"type":"overloaded_error"}}"#,
            b"not json",
        ] {
            assert!(matches!(parse_anthropic(bad), Err(ProviderError::Envelope(_))), "{}", String::from_utf8_lossy(bad));
        }
        let huge = format!(
            r#"{{"content":[{{"type":"text","text":"{}"}}],"stop_reason":"end_turn"}}"#,
            "a".repeat(MAX_ANSWER_BYTES + 1)
        );
        assert!(parse_anthropic(huge.as_bytes()).is_err());
    }

    #[test]
    fn openai_envelopes() {
        let ok = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{}"},"finish_reason":"stop"}]}"#;
        assert_eq!(parse_openai(ok).unwrap(), "{}");
        assert_eq!(
            parse_openai(br#"{"choices":[{"message":{"content":"x"},"finish_reason":"length"}]}"#),
            Err(ProviderError::Truncated)
        );
        assert_eq!(
            parse_openai(br#"{"choices":[{"message":{"content":null,"refusal":"no"}}]}"#),
            Err(ProviderError::Refused)
        );
        assert!(parse_openai(br#"{"choices":[]}"#).is_err());
        assert!(
            parse_openai(
                br#"{"choices":[{"message":{"content":"a"}},{"message":{"content":"b"}}]}"#
            )
            .is_err()
        );
        assert!(
            parse_openai(br#"{"choices":[{"message":{"content":"","tool_calls":[{"id":"1"}]}}]}"#)
                .is_err()
        );
        assert_eq!(
            parse_openai(br#"{"choices":[{"message":{"content":"{}","tool_calls":[]}}]}"#).unwrap(),
            "{}"
        );
    }
}
