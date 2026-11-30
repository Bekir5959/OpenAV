// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The bounded subset of a CAPE JSON report that OpenAV uses (D-184).
//!
//! Only these fields are read (all optional, version differences tolerated):
//! `malscore`, `signatures[].{name, description, severity, confidence, families}`,
//! `ttps[].{signature, ttps}`, `detections` (a string or `[{family}]`),
//! `behavior.summary.{files, write_files, delete_files, keys, write_keys, executed_commands,
//! mutexes, created_services, started_services}`, `network.{hosts, domains, http, dns}` and
//! `dropped[].{sha256, size, type}` / `CAPE.payloads[].{sha256, cape_type}`.
//! Everything else is skipped without being stored. Every list is capped, every string is
//! cleaned (control and bidi characters replaced) and truncated, numbers are clamped, hashes,
//! IP addresses, domain names and ATT&CK identifiers are validated before they are kept.
//! The report is untrusted input (fuzz target `cape_report_parse`).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::bounded::{Capped, LNum, LStr};

/// Most signatures kept.
pub const MAX_SIGNATURES: usize = 128;
/// Most entries kept per IOC list (hosts, domains, URLs, DNS requests) and per behaviour list.
pub const MAX_IOCS: usize = 64;
/// Most dropped-file and payload hashes kept.
pub const MAX_DROPPED: usize = 128;
/// Most ATT&CK identifiers kept.
pub const MAX_ATTACK: usize = 64;
/// Most family names kept.
pub const MAX_FAMILIES: usize = 16;

#[derive(Debug, Default, Deserialize)]
struct RawReport {
    #[serde(default)]
    malscore: LNum,
    #[serde(default)]
    signatures: Capped<RawSignature, MAX_SIGNATURES>,
    #[serde(default)]
    ttps: Capped<RawTtp, 256>,
    #[serde(default)]
    detections: RawDetections,
    #[serde(default)]
    behavior: Option<RawBehavior>,
    #[serde(default)]
    network: Option<RawNetwork>,
    #[serde(default)]
    dropped: Capped<RawDropped, MAX_DROPPED>,
    #[serde(default, rename = "CAPE")]
    cape: Option<RawCape>,
}

#[derive(Debug, Default, Deserialize)]
struct RawSignature {
    #[serde(default)]
    name: LStr,
    #[serde(default)]
    description: LStr,
    #[serde(default)]
    severity: LNum,
    #[serde(default)]
    confidence: LNum,
    #[serde(default)]
    families: Capped<LStr, MAX_FAMILIES>,
}

#[derive(Debug, Default, Deserialize)]
struct RawTtp {
    #[serde(default)]
    signature: LStr,
    #[serde(default)]
    ttps: Capped<LStr, 32>,
}

/// `detections` is `"Family"` in older CAPE versions and `[{"family": "…", …}]` in newer ones.
#[derive(Debug, Default)]
struct RawDetections(Vec<String>);

impl<'de> Deserialize<'de> for RawDetections {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Det {
            #[serde(default)]
            family: LStr,
        }
        let v = serde_json::Value::deserialize(d)?;
        let mut out = Vec::new();
        match v {
            serde_json::Value::String(s) => out.push(crate::bounded::clean_text(&s)),
            serde_json::Value::Array(items) => {
                for item in items.into_iter().take(MAX_FAMILIES) {
                    if let Some(f) = Det::deserialize(item)
                        .ok()
                        .and_then(|det| det.family.get().map(str::to_string))
                    {
                        out.push(f);
                    }
                }
            }
            _ => {}
        }
        Ok(Self(out))
    }
}

#[derive(Debug, Default, Deserialize)]
struct RawBehavior {
    #[serde(default)]
    summary: Option<RawSummary>,
}

#[derive(Debug, Default, Deserialize)]
struct RawSummary {
    #[serde(default)]
    files: Capped<LStr, 0>,
    #[serde(default)]
    write_files: Capped<LStr, MAX_IOCS>,
    #[serde(default)]
    delete_files: Capped<LStr, MAX_IOCS>,
    #[serde(default)]
    keys: Capped<LStr, 0>,
    #[serde(default)]
    write_keys: Capped<LStr, MAX_IOCS>,
    #[serde(default)]
    executed_commands: Capped<LStr, MAX_IOCS>,
    #[serde(default)]
    mutexes: Capped<LStr, MAX_IOCS>,
    #[serde(default)]
    created_services: Capped<LStr, MAX_IOCS>,
    #[serde(default)]
    started_services: Capped<LStr, MAX_IOCS>,
}

#[derive(Debug, Default, Deserialize)]
struct RawNetwork {
    #[serde(default)]
    hosts: Capped<RawHost, MAX_IOCS>,
    #[serde(default)]
    domains: Capped<RawDomain, MAX_IOCS>,
    #[serde(default)]
    http: Capped<RawHttp, MAX_IOCS>,
    #[serde(default)]
    dns: Capped<RawDns, MAX_IOCS>,
}

/// A host is a bare IP string in older versions and `{"ip": …}` in newer ones.
#[derive(Debug, Default)]
struct RawHost(Option<String>);

impl<'de> Deserialize<'de> for RawHost {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Obj {
            #[serde(default)]
            ip: LStr,
        }
        let v = serde_json::Value::deserialize(d)?;
        Ok(Self(match v {
            serde_json::Value::String(s) => Some(s),
            other => Obj::deserialize(other)
                .ok()
                .and_then(|o| o.ip.get().map(str::to_string)),
        }))
    }
}

#[derive(Debug, Default, Deserialize)]
struct RawDomain {
    #[serde(default)]
    domain: LStr,
}

#[derive(Debug, Default, Deserialize)]
struct RawHttp {
    #[serde(default)]
    uri: LStr,
    #[serde(default)]
    method: LStr,
}

#[derive(Debug, Default, Deserialize)]
struct RawDns {
    #[serde(default)]
    request: LStr,
}

#[derive(Debug, Default, Deserialize)]
struct RawDropped {
    #[serde(default)]
    sha256: LStr,
    #[serde(default)]
    size: LNum,
    #[serde(default, rename = "type")]
    file_type: LStr,
}

#[derive(Debug, Default, Deserialize)]
struct RawCape {
    #[serde(default)]
    payloads: Capped<RawPayload, MAX_DROPPED>,
}

#[derive(Debug, Default, Deserialize)]
struct RawPayload {
    #[serde(default)]
    sha256: LStr,
    #[serde(default)]
    cape_type: LStr,
}

/// One CAPE signature that fired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureFact {
    /// Signature name (cleaned text).
    pub name: String,
    /// Description (cleaned text).
    pub description: String,
    /// Severity 0..=5 (CAPE uses 1..=5).
    pub severity: u8,
    /// Confidence 0..=100.
    pub confidence: u8,
    /// Validated ATT&CK identifiers attributed to this signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
}

/// A file the sample dropped or a payload CAPE extracted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DroppedFact {
    /// SHA-256 (lower-case hex, validated).
    pub sha256: String,
    /// Size in bytes, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// File type text or CAPE payload type (cleaned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Behaviour summary: counts of every list and bounded samples of the telling ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorFacts {
    /// Files touched (count only).
    pub files: u64,
    /// Files written.
    pub files_written: u64,
    /// Files deleted.
    pub files_deleted: u64,
    /// Registry keys touched (count only).
    pub keys: u64,
    /// Registry keys written.
    pub keys_written: u64,
    /// Commands executed.
    pub commands: u64,
    /// Mutexes.
    pub mutexes: u64,
    /// Services created or started.
    pub services: u64,
    /// Sample of executed commands.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_samples: Vec<String>,
    /// Sample of written registry keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_samples: Vec<String>,
    /// Sample of created/started service names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_samples: Vec<String>,
    /// Sample of mutex names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutex_samples: Vec<String>,
}

/// Network indicators (validated where a format exists).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkFacts {
    /// Contacted IP addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Contacted domain names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// HTTP requests (`METHOD uri`, cleaned and truncated).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http: Vec<String>,
    /// DNS queries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    /// Entries in the report lists (before caps and validation).
    pub total: u64,
}

/// Everything OpenAV keeps from one CAPE report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetonationFacts {
    /// CAPE's overall score, clamped to 0.0..=10.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malscore: Option<f64>,
    /// Malware families CAPE detected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub families: Vec<String>,
    /// Signatures that fired (at most [`MAX_SIGNATURES`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<SignatureFact>,
    /// Signatures in the report (before the cap).
    pub signatures_total: u64,
    /// All validated ATT&CK identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Behaviour summary.
    pub behavior: BehaviorFacts,
    /// Network indicators.
    pub network: NetworkFacts,
    /// Dropped files and extracted payloads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<DroppedFact>,
    /// Some list was capped or had malformed entries.
    pub truncated: bool,
}

/// Why a report was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportError {
    /// Larger than the configured cap.
    TooLarge,
    /// Not a JSON object, too deeply nested or otherwise malformed (serde_json message).
    Malformed(String),
    /// The server answered with an error object instead of a report.
    ServerError(String),
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("report larger than the configured cap"),
            Self::Malformed(e) => write!(f, "malformed report: {e}"),
            Self::ServerError(e) => write!(f, "sandbox returned an error instead of a report: {e}"),
        }
    }
}

impl std::error::Error for ReportError {}

/// Whether `s` is a technique id `T1234` or sub-technique `T1234.001`.
#[must_use]
pub fn is_attack_id(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: &[u8]| r.iter().all(u8::is_ascii_digit);
    match b {
        [b'T', rest @ ..] if rest.len() == 4 => digits(rest),
        [b'T', rest @ ..] if rest.len() == 8 => {
            rest.get(..4).is_some_and(digits)
                && rest.get(4) == Some(&b'.')
                && rest.get(5..).is_some_and(digits)
        }
        _ => false,
    }
}

/// Whether `s` is 64 hex digits.
#[must_use]
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn clamp_u8(n: LNum, max: f64) -> u8 {
    // Clamped to 0..=max (≤ 100) before the cast, so it cannot truncate or wrap.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let v = n.0.unwrap_or(0.0).clamp(0.0, max).round() as u8;
    v
}

fn texts<const N: usize>(c: &Capped<LStr, N>) -> Vec<String> {
    c.items
        .iter()
        .filter_map(|s| s.get().map(str::to_string))
        .collect()
}

fn push_unique(out: &mut Vec<String>, value: String, max: usize) {
    if out.len() < max && !out.contains(&value) {
        out.push(value);
    }
}

/// Parses a report body of at most `max_len` bytes.
///
/// # Errors
/// See [`ReportError`].
pub fn parse_report(body: &[u8], max_len: usize) -> Result<DetonationFacts, ReportError> {
    if body.len() > max_len {
        return Err(ReportError::TooLarge);
    }
    // An error object instead of a report (`{"error": true, "error_value": "…"}`).
    #[derive(Deserialize)]
    struct ErrorProbe {
        #[serde(default)]
        error: Option<serde_json::Value>,
        #[serde(default)]
        error_value: LStr,
    }
    // serde would also accept a JSON array for a struct (fields by position): only objects.
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(ReportError::Malformed(
            "the report is not a JSON object".to_string(),
        ));
    }
    let raw: RawReport =
        serde_json::from_slice(body).map_err(|e| ReportError::Malformed(e.to_string()))?;
    if let Ok(probe) = serde_json::from_slice::<ErrorProbe>(body)
        && probe.error == Some(serde_json::Value::Bool(true))
    {
        return Err(ReportError::ServerError(
            probe.error_value.get().unwrap_or("unspecified").to_string(),
        ));
    }

    let mut truncated =
        raw.signatures.truncated() || raw.dropped.truncated() || raw.ttps.truncated();

    // ATT&CK identifiers per signature name, from the top-level `ttps` list.
    let mut attack_all: Vec<String> = Vec::new();
    let mut per_sig: Vec<(String, Vec<String>)> = Vec::new();
    for t in &raw.ttps.items {
        let ids: Vec<String> = t
            .ttps
            .items
            .iter()
            .filter_map(|s| s.get())
            .filter(|s| is_attack_id(s))
            .map(str::to_string)
            .collect();
        for id in &ids {
            push_unique(&mut attack_all, id.clone(), MAX_ATTACK);
        }
        if let Some(name) = t.signature.get() {
            per_sig.push((name.to_string(), ids));
        }
    }

    let mut families: Vec<String> = raw
        .detections
        .0
        .into_iter()
        .filter(|f| !f.is_empty())
        .collect();
    let mut signatures = Vec::new();
    for s in raw.signatures.items {
        let Some(name) = s.name.get().map(str::to_string) else {
            truncated = true;
            continue;
        };
        for f in texts(&s.families) {
            push_unique(&mut families, f, MAX_FAMILIES);
        }
        let mut attack: Vec<String> = Vec::new();
        for (sig, ids) in &per_sig {
            if *sig == name {
                for id in ids {
                    push_unique(&mut attack, id.clone(), 16);
                }
            }
        }
        signatures.push(SignatureFact {
            description: s.description.get().unwrap_or_default().to_string(),
            severity: clamp_u8(s.severity, 5.0),
            confidence: clamp_u8(s.confidence, 100.0),
            name,
            attack,
        });
    }
    families.truncate(MAX_FAMILIES);
    families.dedup();

    let mut behavior = BehaviorFacts::default();
    if let Some(sum) = raw.behavior.and_then(|b| b.summary) {
        behavior.files = sum.files.total;
        behavior.files_written = sum.write_files.total;
        behavior.files_deleted = sum.delete_files.total;
        behavior.keys = sum.keys.total;
        behavior.keys_written = sum.write_keys.total;
        behavior.commands = sum.executed_commands.total;
        behavior.mutexes = sum.mutexes.total;
        behavior.services = sum
            .created_services
            .total
            .saturating_add(sum.started_services.total);
        behavior.command_samples = texts(&sum.executed_commands);
        behavior.key_samples = texts(&sum.write_keys);
        behavior.mutex_samples = texts(&sum.mutexes);
        behavior.service_samples = texts(&sum.created_services);
        for s in texts(&sum.started_services) {
            push_unique(&mut behavior.service_samples, s, MAX_IOCS);
        }
        truncated |= sum.executed_commands.truncated() || sum.write_keys.truncated();
    }

    let mut network = NetworkFacts::default();
    if let Some(net) = raw.network {
        network.total = net
            .hosts
            .total
            .saturating_add(net.domains.total)
            .saturating_add(net.http.total)
            .saturating_add(net.dns.total);
        for h in net.hosts.items {
            if let Some(ip) = h.0.as_deref().and_then(|s| s.trim().parse::<IpAddr>().ok()) {
                push_unique(&mut network.hosts, ip.to_string(), MAX_IOCS);
            }
        }
        for d in net.domains.items {
            if let Some(name) = d.domain.get().filter(|s| is_domain(s)) {
                push_unique(&mut network.domains, name.to_ascii_lowercase(), MAX_IOCS);
            }
        }
        for h in net.http.items {
            if let Some(uri) = h.uri.get() {
                let method = h.method.get().unwrap_or("GET");
                push_unique(
                    &mut network.http,
                    crate::bounded::clean_text(&format!("{method} {uri}")),
                    MAX_IOCS,
                );
            }
        }
        for d in net.dns.items {
            if let Some(name) = d.request.get().filter(|s| is_domain(s)) {
                push_unique(&mut network.dns, name.to_ascii_lowercase(), MAX_IOCS);
            }
        }
        truncated |= network.total
            > u64::try_from(
                [
                    &network.hosts,
                    &network.domains,
                    &network.http,
                    &network.dns,
                ]
                .iter()
                .map(|l| l.len())
                .fold(0usize, usize::saturating_add),
            )
            .unwrap_or(u64::MAX);
    }

    let mut dropped: Vec<DroppedFact> = Vec::new();
    for d in raw.dropped.items {
        if let Some(h) = d.sha256.get().filter(|h| is_sha256(h)) {
            let sha256 = h.to_ascii_lowercase();
            if dropped.len() < MAX_DROPPED && !dropped.iter().any(|x| x.sha256 == sha256) {
                // Sizes are clamped to u64; fractional or negative sizes are dropped.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let size = d
                    .size
                    .0
                    .filter(|s| *s >= 0.0 && s.fract() == 0.0 && *s < 1.8e19)
                    .map(|s| s as u64);
                dropped.push(DroppedFact {
                    sha256,
                    size,
                    kind: d.file_type.get().map(str::to_string),
                });
            }
        } else {
            truncated = true;
        }
    }
    if let Some(cape) = raw.cape {
        truncated |= cape.payloads.truncated();
        for p in cape.payloads.items {
            if let Some(h) = p.sha256.get().filter(|h| is_sha256(h)) {
                let sha256 = h.to_ascii_lowercase();
                if dropped.len() < MAX_DROPPED && !dropped.iter().any(|x| x.sha256 == sha256) {
                    dropped.push(DroppedFact {
                        sha256,
                        size: None,
                        kind: p.cape_type.get().map(|t| format!("CAPE payload: {t}")),
                    });
                }
            }
        }
    }

    Ok(DetonationFacts {
        malscore: raw.malscore.0.map(|m| m.clamp(0.0, 10.0)),
        families,
        signatures_total: raw.signatures.total,
        signatures,
        attack: attack_all,
        behavior,
        network,
        dropped,
        truncated,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A synthetic report shaped like CAPEv2 output (no real sample data).
    pub(crate) const SAMPLE: &str = r#"{
      "info": {"id": 42, "score": 8},
      "malscore": 8.5,
      "detections": [{"family": "TestFamily", "details": []}],
      "signatures": [
        {"name": "injection_rwx", "description": "Creates RWX memory", "severity": 3, "confidence": 80, "weight": 2, "families": []},
        {"name": "persistence_autorun", "description": "Installs a Run key", "severity": 4, "confidence": 90, "families": ["OtherFamily"]},
        {"name": "antivm_checks", "description": "Checks for a VM", "severity": 1, "confidence": 30},
        "not a signature",
        {"description": "no name"}
      ],
      "ttps": [{"signature": "persistence_autorun", "ttps": ["T1547.001", "bogus", "T1112"]}],
      "behavior": {"summary": {
        "files": ["C:\\a", "C:\\b"], "write_files": ["C:\\a"], "keys": ["HKLM\\x"],
        "write_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"],
        "executed_commands": ["cmd /c whoami"], "mutexes": ["Global\\m1"],
        "created_services": [], "started_services": ["svc1"]
      }},
      "network": {
        "hosts": ["192.0.2.10", {"ip": "198.51.100.7", "country_name": "x"}, "not-an-ip"],
        "domains": [{"domain": "c2.example.net", "ip": "192.0.2.10"}, {"domain": "bad domain"}],
        "http": [{"uri": "http://c2.example.net/gate.php", "method": "POST", "host": "c2.example.net"}],
        "dns": [{"request": "c2.example.net", "type": "A"}]
      },
      "dropped": [{"name": "x.exe", "sha256": "AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12", "size": 1024, "type": "PE32 executable"}],
      "CAPE": {"payloads": [{"sha256": "cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34", "cape_type": "Injected PE"}]},
      "procmemory": [{"huge": "ignored"}]
    }"#;

    #[test]
    fn parses_the_subset() {
        let f = parse_report(SAMPLE.as_bytes(), 1 << 20).unwrap();
        assert_eq!(f.malscore, Some(8.5));
        assert_eq!(f.families, ["TestFamily", "OtherFamily"]);
        assert_eq!(f.signatures.len(), 3);
        assert_eq!(f.signatures_total, 5);
        assert!(f.truncated);
        let p = &f.signatures[1];
        assert_eq!(
            (p.name.as_str(), p.severity, p.confidence),
            ("persistence_autorun", 4, 90)
        );
        assert_eq!(p.attack, ["T1547.001", "T1112"]);
        assert_eq!(f.attack, ["T1547.001", "T1112"]);
        assert_eq!(f.behavior.files, 2);
        assert_eq!(f.behavior.keys_written, 1);
        assert_eq!(f.behavior.services, 1);
        assert_eq!(f.behavior.command_samples, ["cmd /c whoami"]);
        assert_eq!(f.network.hosts, ["192.0.2.10", "198.51.100.7"]);
        assert_eq!(f.network.domains, ["c2.example.net"]);
        assert_eq!(f.network.http, ["POST http://c2.example.net/gate.php"]);
        assert_eq!(f.network.dns, ["c2.example.net"]);
        assert_eq!(f.dropped.len(), 2);
        assert_eq!(f.dropped[0].sha256, "ab12".repeat(16));
        assert_eq!(f.dropped[0].size, Some(1024));
        assert_eq!(
            f.dropped[1].kind.as_deref(),
            Some("CAPE payload: Injected PE")
        );
    }

    #[test]
    fn tolerates_old_shapes_and_odd_types() {
        let f = parse_report(br#"{"malscore": "12", "detections": "OldFamily", "signatures": {"x": 1}, "network": {"hosts": "x"}, "dropped": null}"#, 1 << 20).unwrap();
        assert_eq!(f.malscore, Some(10.0));
        assert_eq!(f.families, ["OldFamily"]);
        assert!(f.signatures.is_empty());
        let f = parse_report(b"{}", 10).unwrap();
        assert_eq!(f, DetonationFacts::default());
    }

    #[test]
    fn rejects_errors_oversize_and_non_objects() {
        assert_eq!(parse_report(&[b' '; 11], 10), Err(ReportError::TooLarge));
        assert!(matches!(
            parse_report(b"[1,2]", 100),
            Err(ReportError::Malformed(_))
        ));
        assert!(matches!(
            parse_report(b"{\"malscore\": 1", 100),
            Err(ReportError::Malformed(_))
        ));
        // Deep nesting inside a kept field hits serde_json's recursion limit (128).
        let deep = format!(
            "{{\"signatures\":[{}{}]}}",
            "[".repeat(200),
            "]".repeat(200)
        );
        assert!(matches!(
            parse_report(deep.as_bytes(), 1 << 20),
            Err(ReportError::Malformed(_))
        ));
        // Inside a skipped field it is consumed without recursion and without storage.
        let skipped = format!("{{\"x\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(
            parse_report(skipped.as_bytes(), 1 << 20),
            Ok(DetonationFacts::default())
        );
        assert_eq!(
            parse_report(
                br#"{"error": true, "error_value": "Task has a TLP of RED"}"#,
                100
            ),
            Err(ReportError::ServerError("Task has a TLP of RED".into()))
        );
    }

    #[test]
    fn identifiers_are_validated() {
        assert!(is_attack_id("T1059") && is_attack_id("T1059.001"));
        for bad in [
            "T105",
            "T10599",
            "T1059.01",
            "t1059",
            "T1059.0011",
            "X1059",
            "T1059;rm",
        ] {
            assert!(!is_attack_id(bad), "{bad}");
        }
        assert!(is_sha256(&"a".repeat(64)) && !is_sha256(&"g".repeat(64)));
        assert!(
            is_domain("a.example")
                && !is_domain("localhost")
                && !is_domain("a..b")
                && !is_domain("a b.c")
        );
    }

    #[test]
    fn caps_hold_for_huge_lists() {
        let sigs: Vec<String> = (0..1000)
            .map(|i| format!("{{\"name\":\"s{i}\",\"severity\":2}}"))
            .collect();
        let hosts: Vec<String> = (0..1000)
            .map(|i| format!("\"10.0.{}.{}\"", i / 256, i % 256))
            .collect();
        let body = format!(
            "{{\"signatures\":[{}],\"network\":{{\"hosts\":[{}]}}}}",
            sigs.join(","),
            hosts.join(",")
        );
        let f = parse_report(body.as_bytes(), 1 << 20).unwrap();
        assert_eq!(f.signatures.len(), MAX_SIGNATURES);
        assert_eq!(f.signatures_total, 1000);
        assert_eq!(f.network.hosts.len(), MAX_IOCS);
        assert_eq!(f.network.total, 1000);
        assert!(f.truncated);
    }
}
