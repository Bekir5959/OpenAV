// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Behaviour rule files (`rules/behavior/*.toml`): schema, loader and validator.
//!
//! The schema is documented in `docs/RULES.md` §2 (decision D-46). Rule files are untrusted
//! input (they will later arrive through updates): every size is bounded, unknown keys are
//! rejected, and a rule that lacks ATT&CK tags, false-positive notes or positive/negative test
//! names is rejected.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::event::{Event, EventKind, Integrity, Transport};
use crate::matcher::{
    DeviceMap, Matcher, MatcherInput, Norm, OneOrMany, basename, compile, extension,
    normalize_command_line, normalize_dns, normalize_path, normalize_registry_key, normalize_text,
};
use crate::tree::ProcessNode;

/// Maximum size of one rule file in bytes.
pub const MAX_RULE_FILE_BYTES: usize = 256 * 1024;
/// Maximum number of rules in one file.
pub const MAX_RULES_PER_FILE: usize = 256;
/// Maximum number of rules in a [`RuleSet`].
pub const MAX_RULES: usize = 1024;
/// Maximum number of conditions in one rule.
pub const MAX_CONDITIONS: usize = 16;
/// Maximum number of field matchers per condition section (`match`, `process`, `parent`).
pub const MAX_FIELDS: usize = 16;
/// Maximum score of one rule. Below `Policy::default().malicious_threshold` (100) so that one
/// behaviour rule alone can never convict (D-46).
pub const MAX_RULE_SCORE: i32 = 90;
/// Maximum time window of a rule in seconds (one day).
pub const MAX_WINDOW_SECS: u64 = 86_400;
/// Maximum `count` of an `at_least` rule.
pub const MAX_AT_LEAST: u32 = 1024;
/// Maximum length of free-text fields (name, description, false-positive notes) in bytes.
pub const MAX_TEXT_BYTES: usize = 1024;
/// Maximum number of entries in a list field (attack, false_positives, tests, allow).
pub const MAX_LIST: usize = 32;

/// FILETIME ticks per second.
pub(crate) const TICKS_PER_SEC: u64 = 10_000_000;

/// Why a rule file was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// File name (or `<input>`).
    pub origin: String,
    /// Rule id, when the error concerns one rule.
    pub rule: Option<String>,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.rule {
            Some(r) => write!(f, "{}: rule {r}: {}", self.origin, self.message),
            None => write!(f, "{}: {}", self.origin, self.message),
        }
    }
}

impl std::error::Error for RuleError {}

/// Rule severity; also sets the confidence of the emitted signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// Confidence (0–100) of signals produced by rules of this severity.
    #[must_use]
    pub fn confidence(self) -> u8 {
        match self {
            Self::Low => 40,
            Self::Medium => 60,
            Self::High => 75,
            Self::Critical => 90,
        }
    }
}

/// Which process, relative to the rule's **subject** process, performed a condition's event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// The subject itself.
    #[default]
    #[serde(rename = "self")]
    SelfProcess,
    /// The subject's parent (the subjects are the acting process's known children).
    Parent,
    /// Any ancestor of the subject (the subjects are the acting process's known descendants).
    Ancestor,
    /// A direct child of the subject (for `process_start`: the subject started it).
    Child,
    /// Any descendant of the subject.
    Descendant,
}

/// How a rule combines its conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Logic {
    /// Any one condition matches.
    Any,
    /// Every condition matches, in any order, within the window.
    All,
    /// Every condition matches in the listed order within the window.
    Sequence,
    /// At least `n` matching events (of any condition) within the window, optionally all with
    /// the same `group_by` value.
    AtLeast(u32),
}

/// Event kinds a condition can match (`Lost` is not matchable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// `process_start`
    ProcessStart,
    /// `process_stop`
    ProcessStop,
    /// `image_load`
    ImageLoad,
    /// `file_create`
    FileCreate,
    /// `file_write`
    FileWrite,
    /// `file_rename`
    FileRename,
    /// `file_delete`
    FileDelete,
    /// `registry_create_key`
    RegistryCreateKey,
    /// `registry_set_value`
    RegistrySetValue,
    /// `registry_delete`
    RegistryDelete,
    /// `network_connect`
    NetworkConnect,
    /// `dns_query`
    DnsQuery,
}

impl EventType {
    const ALL: [Self; 12] = [
        Self::ProcessStart,
        Self::ProcessStop,
        Self::ImageLoad,
        Self::FileCreate,
        Self::FileWrite,
        Self::FileRename,
        Self::FileDelete,
        Self::RegistryCreateKey,
        Self::RegistrySetValue,
        Self::RegistryDelete,
        Self::NetworkConnect,
        Self::DnsQuery,
    ];

    /// The snake-case name (same as [`EventKind::name`]).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ProcessStart => "process_start",
            Self::ProcessStop => "process_stop",
            Self::ImageLoad => "image_load",
            Self::FileCreate => "file_create",
            Self::FileWrite => "file_write",
            Self::FileRename => "file_rename",
            Self::FileDelete => "file_delete",
            Self::RegistryCreateKey => "registry_create_key",
            Self::RegistrySetValue => "registry_set_value",
            Self::RegistryDelete => "registry_delete",
            Self::NetworkConnect => "network_connect",
            Self::DnsQuery => "dns_query",
        }
    }

    fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name() == s)
    }

    /// Whether `kind` is of this type.
    #[must_use]
    pub fn matches(self, kind: &EventKind) -> bool {
        self.name() == kind.name()
    }
}

/// An event field a condition can match (`[rule.condition.match]` keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// `process_start`: full image path.
    Image,
    /// `process_start`: image basename.
    ImageName,
    /// `process_start`: normalized command line.
    CommandLine,
    /// `process_start`: integrity level name.
    Integrity,
    /// `process_start`: user SID.
    UserSid,
    /// `process_start`: session id.
    SessionId,
    /// `process_stop`: exit code (decimal).
    ExitCode,
    /// File / image events: full path.
    Path,
    /// File / image events: basename.
    FileName,
    /// File / image events: extension without the dot.
    Extension,
    /// `file_rename`: old path.
    From,
    /// `file_rename`: new path.
    To,
    /// `file_rename`: new basename.
    ToName,
    /// `file_rename`: old extension.
    FromExtension,
    /// `file_rename`: new extension.
    ToExtension,
    /// `file_rename`: `"true"` when the extension changed.
    ExtensionChanged,
    /// Registry events: key path.
    Key,
    /// Registry value name.
    Value,
    /// `registry_set_value`: data preview.
    Data,
    /// `network_connect`: `tcp` / `udp`.
    Transport,
    /// `network_connect`: remote IP address.
    RemoteIp,
    /// `network_connect`: remote port.
    RemotePort,
    /// `dns_query`: queried name.
    Name,
}

impl Field {
    const ALL: [Self; 23] = [
        Self::Image,
        Self::ImageName,
        Self::CommandLine,
        Self::Integrity,
        Self::UserSid,
        Self::SessionId,
        Self::ExitCode,
        Self::Path,
        Self::FileName,
        Self::Extension,
        Self::From,
        Self::To,
        Self::ToName,
        Self::FromExtension,
        Self::ToExtension,
        Self::ExtensionChanged,
        Self::Key,
        Self::Value,
        Self::Data,
        Self::Transport,
        Self::RemoteIp,
        Self::RemotePort,
        Self::Name,
    ];

    /// The key used in rule files.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::ImageName => "image_name",
            Self::CommandLine => "command_line",
            Self::Integrity => "integrity",
            Self::UserSid => "user_sid",
            Self::SessionId => "session_id",
            Self::ExitCode => "exit_code",
            Self::Path => "path",
            Self::FileName => "file_name",
            Self::Extension => "extension",
            Self::From => "from",
            Self::To => "to",
            Self::ToName => "to_name",
            Self::FromExtension => "from_extension",
            Self::ToExtension => "to_extension",
            Self::ExtensionChanged => "extension_changed",
            Self::Key => "key",
            Self::Value => "value",
            Self::Data => "data",
            Self::Transport => "transport",
            Self::RemoteIp => "remote_ip",
            Self::RemotePort => "remote_port",
            Self::Name => "name",
        }
    }

    fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == s)
    }

    fn norm(self) -> Norm {
        match self {
            Self::Image | Self::Path | Self::From | Self::To => Norm::Path,
            Self::ImageName | Self::FileName | Self::ToName => Norm::Name,
            Self::Extension | Self::FromExtension | Self::ToExtension => Norm::Extension,
            Self::CommandLine => Norm::CommandLine,
            Self::Key => Norm::Registry,
            Self::Name => Norm::Dns,
            _ => Norm::Text,
        }
    }

    fn valid_for(self, t: EventType) -> bool {
        use EventType as E;
        match self {
            Self::Image
            | Self::ImageName
            | Self::CommandLine
            | Self::Integrity
            | Self::UserSid
            | Self::SessionId => t == E::ProcessStart,
            Self::ExitCode => t == E::ProcessStop,
            Self::Path | Self::FileName | Self::Extension => matches!(
                t,
                E::ImageLoad | E::FileCreate | E::FileWrite | E::FileDelete
            ),
            Self::From
            | Self::To
            | Self::ToName
            | Self::FromExtension
            | Self::ToExtension
            | Self::ExtensionChanged => t == E::FileRename,
            Self::Key => matches!(
                t,
                E::RegistryCreateKey | E::RegistrySetValue | E::RegistryDelete
            ),
            Self::Value => matches!(t, E::RegistrySetValue | E::RegistryDelete),
            Self::Data => t == E::RegistrySetValue,
            Self::Transport | Self::RemoteIp | Self::RemotePort => t == E::NetworkConnect,
            Self::Name => t == E::DnsQuery,
        }
    }

    /// The normalized value of this field in `event`, or `None` when the event has no such
    /// value (a missing value never matches).
    #[must_use]
    pub fn extract(self, event: &Event, devices: &DeviceMap) -> Option<String> {
        use EventKind as K;
        let path = |p: &str| normalize_path(p, devices);
        match (&event.kind, self) {
            (K::ProcessStart { image, .. }, Self::Image) => Some(path(image)),
            (K::ProcessStart { image, .. }, Self::ImageName) => {
                Some(basename(&path(image)).to_owned())
            }
            (K::ProcessStart { command_line, .. }, Self::CommandLine) => {
                Some(normalize_command_line(command_line))
            }
            (K::ProcessStart { integrity, .. }, Self::Integrity) => {
                integrity.map(|i| integrity_name(i).to_owned())
            }
            (K::ProcessStart { user_sid, .. }, Self::UserSid) => {
                user_sid.as_deref().map(normalize_text)
            }
            (K::ProcessStart { session_id, .. }, Self::SessionId) => {
                session_id.map(|s| s.to_string())
            }
            (K::ProcessStop { exit_code }, Self::ExitCode) => exit_code.map(|c| c.to_string()),
            (
                K::ImageLoad { path: p }
                | K::FileCreate { path: p }
                | K::FileWrite { path: p }
                | K::FileDelete { path: p },
                f,
            ) => {
                let n = path(p);
                match f {
                    Self::Path => Some(n),
                    Self::FileName => Some(basename(&n).to_owned()),
                    Self::Extension => Some(extension(&n).to_owned()),
                    _ => None,
                }
            }
            (K::FileRename { from, to }, f) => {
                // An empty `from` means the sensor does not know the old name: every field
                // derived from it is unknown (no condition on it can match).
                let from_known = !from.is_empty();
                let (from, to) = (path(from), path(to));
                match f {
                    Self::From | Self::FromExtension | Self::ExtensionChanged if !from_known => {
                        None
                    }
                    Self::From => Some(from),
                    Self::To => Some(to),
                    Self::ToName => Some(basename(&to).to_owned()),
                    Self::FromExtension => Some(extension(&from).to_owned()),
                    Self::ToExtension => Some(extension(&to).to_owned()),
                    Self::ExtensionChanged => {
                        Some((extension(&from) != extension(&to)).to_string())
                    }
                    _ => None,
                }
            }
            (
                K::RegistryCreateKey { key }
                | K::RegistrySetValue { key, .. }
                | K::RegistryDelete { key, .. },
                Self::Key,
            ) => Some(normalize_registry_key(key)),
            (K::RegistrySetValue { value, .. }, Self::Value) => Some(normalize_text(value)),
            (K::RegistryDelete { value, .. }, Self::Value) => value.as_deref().map(normalize_text),
            (K::RegistrySetValue { data_preview, .. }, Self::Data) => {
                data_preview.as_deref().map(normalize_text)
            }
            (K::NetworkConnect { transport, .. }, Self::Transport) => Some(
                match transport {
                    Transport::Tcp => "tcp",
                    Transport::Udp => "udp",
                }
                .to_owned(),
            ),
            (K::NetworkConnect { remote, .. }, Self::RemoteIp) => Some(remote.ip().to_string()),
            (K::NetworkConnect { remote, .. }, Self::RemotePort) => Some(remote.port().to_string()),
            (K::DnsQuery { name }, Self::Name) => Some(normalize_dns(name)),
            _ => None,
        }
    }
}

fn integrity_name(i: Integrity) -> &'static str {
    match i {
        Integrity::Untrusted => "untrusted",
        Integrity::Low => "low",
        Integrity::Medium => "medium",
        Integrity::High => "high",
        Integrity::System => "system",
    }
}

/// A process attribute (`[rule.condition.process]` / `[rule.condition.parent]` keys), read from
/// the process tree. Placeholder processes have no attributes, so such matchers do not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcField {
    /// Full image path.
    Image,
    /// Image basename.
    ImageName,
    /// Normalized command line.
    CommandLine,
    /// Integrity level name.
    Integrity,
    /// User SID.
    UserSid,
}

impl ProcField {
    fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "image" => Self::Image,
            "image_name" => Self::ImageName,
            "command_line" => Self::CommandLine,
            "integrity" => Self::Integrity,
            "user_sid" => Self::UserSid,
            _ => return None,
        })
    }

    fn norm(self) -> Norm {
        match self {
            Self::Image => Norm::Path,
            Self::ImageName => Norm::Name,
            Self::CommandLine => Norm::CommandLine,
            Self::Integrity | Self::UserSid => Norm::Text,
        }
    }

    /// The normalized attribute of `node`, if known.
    #[must_use]
    pub fn extract(self, node: &ProcessNode) -> Option<String> {
        match self {
            Self::Image => node.image_norm.clone(),
            Self::ImageName => node.image_name().map(str::to_owned),
            Self::CommandLine => node.command_line_norm.clone(),
            Self::Integrity => node.integrity.map(|i| integrity_name(i).to_owned()),
            Self::UserSid => node.user_sid.as_deref().map(normalize_text),
        }
    }
}

/// One compiled condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// Name (unique within the rule).
    pub name: String,
    /// Event kind.
    pub event: EventType,
    /// Process scope relative to the subject.
    pub scope: Scope,
    pub(crate) fields: Vec<(Field, Matcher)>,
    pub(crate) process: Vec<(ProcField, Matcher)>,
    pub(crate) parent: Vec<(ProcField, Matcher)>,
}

/// A per-image score reduction (never disables the rule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Allow {
    /// Normalized image basenames of the subject process.
    pub image_names: Vec<String>,
    /// The reduced score (lower than the rule's score).
    pub score: i32,
    /// Why.
    pub reason: String,
}

/// Test names a rule is tied to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTests {
    /// Scenarios that must raise this rule.
    pub positive: Vec<String>,
    /// Scenarios that must not raise this rule.
    pub negative: Vec<String>,
}

/// One validated, compiled behaviour rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Stable id (`B-…`), used as the signal id.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// ATT&CK technique ids (non-empty).
    pub attack: Vec<String>,
    /// Known false-positive sources (non-empty; may say "none known").
    pub false_positives: Vec<String>,
    /// Severity.
    pub severity: Severity,
    /// Score of one hit (1..=[`MAX_RULE_SCORE`]).
    pub score: i32,
    /// How conditions combine.
    pub logic: Logic,
    /// Window in FILETIME ticks (0 for `any`).
    pub window: u64,
    /// `at_least` only: matching events must share this field's value.
    pub group_by: Option<Field>,
    /// `at_least` only: only events with **different** values of this field count (for example
    /// `remote_ip`: connections to `count` distinct hosts). Events without the field never match.
    pub distinct: Option<Field>,
    /// Conditions in file order.
    pub conditions: Vec<Condition>,
    /// Tied test scenarios.
    pub tests: RuleTests,
    /// Score reductions for named images.
    pub allow: Vec<Allow>,
}

impl Rule {
    /// The score of a hit whose subject has image basename `image_name` (normalized), after the
    /// allow-list, and the reason of the reduction if one applied.
    #[must_use]
    pub fn score_for(&self, image_name: Option<&str>) -> (i32, Option<&str>) {
        if let Some(name) = image_name {
            for a in &self.allow {
                if a.image_names.iter().any(|n| n == name) {
                    return (a.score, Some(a.reason.as_str()));
                }
            }
        }
        (self.score, None)
    }
}

/// A validated set of rules with unique ids.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    /// Builds a set, rejecting duplicate ids and more than [`MAX_RULES`] rules.
    ///
    /// # Errors
    /// The first duplicate id or the size violation.
    pub fn new(rules: Vec<Rule>) -> Result<Self, RuleError> {
        if rules.len() > MAX_RULES {
            return Err(err("<set>", None, format!("more than {MAX_RULES} rules")));
        }
        let mut seen = BTreeSet::new();
        for r in &rules {
            if !seen.insert(r.id.as_str()) {
                return Err(err("<set>", Some(&r.id), "duplicate rule id".to_owned()));
            }
        }
        Ok(Self { rules })
    }

    /// The rules.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Number of rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Loads every `*.toml` file directly inside `dir` (sorted by name; not recursive).
    ///
    /// # Errors
    /// I/O errors, oversized files, invalid rules and duplicate ids across files.
    pub fn load_dir(dir: &Path) -> Result<Self, RuleError> {
        let origin = dir.display().to_string();
        let rd = std::fs::read_dir(dir).map_err(|e| err(&origin, None, e.to_string()))?;
        let mut files = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| err(&origin, None, e.to_string()))?;
            let path = entry.path();
            let is_file = entry.file_type().is_ok_and(|t| t.is_file());
            if is_file
                && path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
            {
                files.push(path);
            }
        }
        files.sort();
        let mut rules = Vec::new();
        for f in files {
            let origin = f.display().to_string();
            let file = std::fs::File::open(&f).map_err(|e| err(&origin, None, e.to_string()))?;
            let mut buf = Vec::new();
            let limit = u64::try_from(MAX_RULE_FILE_BYTES)
                .unwrap_or(u64::MAX)
                .saturating_add(1);
            file.take(limit)
                .read_to_end(&mut buf)
                .map_err(|e| err(&origin, None, e.to_string()))?;
            rules.extend(parse_rules_bytes(&buf, &origin)?);
            if rules.len() > MAX_RULES {
                return Err(err(&origin, None, format!("more than {MAX_RULES} rules")));
            }
        }
        Self::new(rules)
    }
}

fn err(origin: &str, rule: Option<&str>, message: String) -> RuleError {
    RuleError {
        origin: origin.to_owned(),
        rule: rule.map(str::to_owned),
        message,
    }
}

// ---------------------------------------------------------------------------------------------
// File schema (serde) — converted into `Rule` by `compile_rule`.

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RuleSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    id: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    attack: Vec<String>,
    false_positives: Vec<String>,
    severity: Severity,
    score: i64,
    #[serde(default)]
    logic: Option<String>,
    #[serde(default)]
    count: Option<i64>,
    #[serde(default)]
    group_by: Option<String>,
    #[serde(default)]
    distinct: Option<String>,
    #[serde(default)]
    window_secs: Option<i64>,
    condition: Vec<ConditionSpec>,
    tests: RuleTests,
    #[serde(default)]
    allow: Vec<AllowSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionSpec {
    name: String,
    event: String,
    #[serde(default)]
    scope: Scope,
    #[serde(default, rename = "match")]
    fields: BTreeMap<String, MatcherInput>,
    #[serde(default)]
    process: BTreeMap<String, MatcherInput>,
    #[serde(default)]
    parent: BTreeMap<String, MatcherInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowSpec {
    image_name: OneOrMany,
    score: i64,
    reason: String,
}

/// Parses rule-file bytes (size limit and UTF-8 checked first).
///
/// # Errors
/// Oversized input, invalid UTF-8, TOML syntax errors and schema violations.
pub fn parse_rules_bytes(bytes: &[u8], origin: &str) -> Result<Vec<Rule>, RuleError> {
    if bytes.len() > MAX_RULE_FILE_BYTES {
        return Err(err(
            origin,
            None,
            format!("rule file larger than {MAX_RULE_FILE_BYTES} bytes"),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| err(origin, None, "rule file is not UTF-8".to_owned()))?;
    parse_rules(text, origin)
}

/// Parses and validates the rules of one TOML document.
///
/// # Errors
/// Oversized input, TOML syntax errors and schema violations (first error only).
pub fn parse_rules(text: &str, origin: &str) -> Result<Vec<Rule>, RuleError> {
    if text.len() > MAX_RULE_FILE_BYTES {
        return Err(err(
            origin,
            None,
            format!("rule file larger than {MAX_RULE_FILE_BYTES} bytes"),
        ));
    }
    let file: RuleFile = toml::from_str(text).map_err(|e| {
        let mut msg = e.message().to_owned();
        if let Some(span) = e.span() {
            let line = text
                .get(..span.start)
                .map_or(0, |s| s.bytes().filter(|b| *b == b'\n').count())
                .saturating_add(1);
            msg = format!("line {line}: {msg}");
        }
        err(origin, None, msg)
    })?;
    if file.rule.is_empty() {
        return Err(err(origin, None, "no [[rule]] in file".to_owned()));
    }
    if file.rule.len() > MAX_RULES_PER_FILE {
        return Err(err(
            origin,
            None,
            format!("more than {MAX_RULES_PER_FILE} rules in one file"),
        ));
    }
    let mut out = Vec::with_capacity(file.rule.len());
    let mut ids = BTreeSet::new();
    for spec in file.rule {
        let id = spec.id.clone();
        let rule = compile_rule(spec).map_err(|m| err(origin, Some(&bounded_id(&id)), m))?;
        if !ids.insert(rule.id.clone()) {
            return Err(err(origin, Some(&rule.id), "duplicate rule id".to_owned()));
        }
        out.push(rule);
    }
    Ok(out)
}

fn bounded_id(id: &str) -> String {
    id.chars().take(64).collect()
}

fn check_text(what: &str, s: &str) -> Result<(), String> {
    if s.trim().is_empty() {
        return Err(format!("`{what}` must not be empty"));
    }
    if s.len() > MAX_TEXT_BYTES {
        return Err(format!("`{what}` longer than {MAX_TEXT_BYTES} bytes"));
    }
    if s.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("`{what}` contains a control character"));
    }
    Ok(())
}

fn check_list(what: &str, list: &[String]) -> Result<(), String> {
    if list.is_empty() {
        return Err(format!("`{what}` must not be empty"));
    }
    if list.len() > MAX_LIST {
        return Err(format!("`{what}` has more than {MAX_LIST} entries"));
    }
    list.iter().try_for_each(|s| check_text(what, s))
}

fn valid_id(id: &str) -> bool {
    id.len() <= 32
        && id.strip_prefix("B-").is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// `T1234` or `T1234.567`.
fn valid_attack(t: &str) -> bool {
    let b = t.as_bytes();
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    match b {
        [b'T', rest @ ..] if rest.len() == 4 => digits(rest),
        [b'T', rest @ ..] if rest.len() == 8 => match rest.split_at(4) {
            (main, [b'.', sub @ ..]) => digits(main) && digits(sub),
            _ => false,
        },
        _ => false,
    }
}

fn valid_test_name(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 64
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn compile_rule(spec: RuleSpec) -> Result<Rule, String> {
    if !valid_id(&spec.id) {
        return Err("`id` must be `B-` followed by 1-30 letters, digits or `-`".to_owned());
    }
    check_text("name", &spec.name)?;
    if let Some(d) = &spec.description {
        check_text("description", d)?;
    }
    check_list("attack", &spec.attack)?;
    if let Some(bad) = spec.attack.iter().find(|t| !valid_attack(t)) {
        return Err(format!(
            "`attack` entry {bad:?} is not an ATT&CK id (T1234 or T1234.567)"
        ));
    }
    check_list("false_positives", &spec.false_positives)?;
    let score = i32::try_from(spec.score)
        .ok()
        .filter(|s| (1..=MAX_RULE_SCORE).contains(s))
        .ok_or_else(|| format!("`score` must be in 1..={MAX_RULE_SCORE}"))?;
    for (what, list) in [
        ("tests.positive", &spec.tests.positive),
        ("tests.negative", &spec.tests.negative),
    ] {
        if list.is_empty() {
            return Err(format!("`{what}` must name at least one test"));
        }
        if list.len() > MAX_LIST {
            return Err(format!("`{what}` has more than {MAX_LIST} entries"));
        }
        if let Some(bad) = list.iter().find(|t| !valid_test_name(t)) {
            return Err(format!(
                "`{what}` entry {:?} must be 1-64 of [a-z0-9_-]",
                bounded_id(bad)
            ));
        }
    }

    // Conditions.
    if spec.condition.is_empty() {
        return Err("at least one [[rule.condition]] is required".to_owned());
    }
    if spec.condition.len() > MAX_CONDITIONS {
        return Err(format!("more than {MAX_CONDITIONS} conditions"));
    }
    let mut names = BTreeSet::new();
    let mut conditions = Vec::with_capacity(spec.condition.len());
    for c in spec.condition {
        let cond = compile_condition(c)?;
        if !names.insert(cond.name.clone()) {
            return Err(format!("duplicate condition name {:?}", cond.name));
        }
        conditions.push(cond);
    }

    // Logic, window, count, group_by.
    let logic_name = spec.logic.as_deref().unwrap_or("any");
    let logic = match logic_name {
        "any" => Logic::Any,
        "all" => Logic::All,
        "sequence" => Logic::Sequence,
        "at_least" => {
            let n = spec
                .count
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (2..=MAX_AT_LEAST).contains(n))
                .ok_or_else(|| format!("`at_least` needs `count` in 2..={MAX_AT_LEAST}"))?;
            Logic::AtLeast(n)
        }
        _ => return Err("`logic` must be any | all | sequence | at_least".to_owned()),
    };
    if spec.count.is_some() && !matches!(logic, Logic::AtLeast(_)) {
        return Err("`count` is only valid with logic = \"at_least\"".to_owned());
    }
    if matches!(logic, Logic::All | Logic::Sequence) && conditions.len() < 2 {
        return Err(format!(
            "logic = \"{logic_name}\" needs at least two conditions"
        ));
    }
    let window = match (logic, spec.window_secs) {
        (Logic::Any, None) => 0,
        (Logic::Any, Some(_)) => {
            return Err("`window_secs` is not valid with logic = \"any\"".to_owned());
        }
        (_, None) => return Err(format!("logic = \"{logic_name}\" needs `window_secs`")),
        (_, Some(w)) => u64::try_from(w)
            .ok()
            .filter(|w| (1..=MAX_WINDOW_SECS).contains(w))
            .ok_or_else(|| format!("`window_secs` must be in 1..={MAX_WINDOW_SECS}"))?
            .saturating_mul(TICKS_PER_SEC),
    };
    let group_by = match &spec.group_by {
        None => None,
        Some(g) => {
            if !matches!(logic, Logic::AtLeast(_)) {
                return Err("`group_by` is only valid with logic = \"at_least\"".to_owned());
            }
            let f = Field::from_name(g).ok_or_else(|| format!("unknown `group_by` field {g:?}"))?;
            if let Some(c) = conditions.iter().find(|c| !f.valid_for(c.event)) {
                return Err(format!(
                    "`group_by` field {g:?} does not exist for condition {:?} ({})",
                    c.name,
                    c.event.name()
                ));
            }
            Some(f)
        }
    };
    let distinct = match &spec.distinct {
        None => None,
        Some(d) => {
            if !matches!(logic, Logic::AtLeast(_)) {
                return Err("`distinct` is only valid with logic = \"at_least\"".to_owned());
            }
            let f = Field::from_name(d).ok_or_else(|| format!("unknown `distinct` field {d:?}"))?;
            if group_by == Some(f) {
                return Err("`distinct` and `group_by` must name different fields".to_owned());
            }
            if let Some(c) = conditions.iter().find(|c| !f.valid_for(c.event)) {
                return Err(format!(
                    "`distinct` field {d:?} does not exist for condition {:?} ({})",
                    c.name,
                    c.event.name()
                ));
            }
            Some(f)
        }
    };

    // Allow-list (score reduction only).
    if spec.allow.len() > MAX_LIST {
        return Err(format!("more than {MAX_LIST} allow entries"));
    }
    let mut allow = Vec::with_capacity(spec.allow.len());
    for a in spec.allow {
        check_list("allow.image_name", &a.image_name.0)?;
        check_text("allow.reason", &a.reason)?;
        let reduced = i32::try_from(a.score)
            .ok()
            .filter(|s| (0..score).contains(s))
            .ok_or_else(|| {
                format!("`allow.score` must be in 0..{score} (lower than the rule's score)")
            })?;
        let mut image_names = Vec::with_capacity(a.image_name.0.len());
        for n in &a.image_name.0 {
            if n.contains(['\\', '/', '*', '?']) {
                return Err(format!(
                    "`allow.image_name` {:?} must be a plain image basename",
                    bounded_id(n)
                ));
            }
            image_names.push(normalize_text(n));
        }
        allow.push(Allow {
            image_names,
            score: reduced,
            reason: a.reason,
        });
    }

    Ok(Rule {
        id: spec.id,
        name: spec.name,
        description: spec.description,
        attack: spec.attack,
        false_positives: spec.false_positives,
        severity: spec.severity,
        score,
        logic,
        window,
        group_by,
        distinct,
        conditions,
        tests: spec.tests,
        allow,
    })
}

fn compile_condition(c: ConditionSpec) -> Result<Condition, String> {
    if !valid_test_name(&c.name) {
        return Err(format!(
            "condition name {:?} must be 1-64 of [a-z0-9_-]",
            bounded_id(&c.name)
        ));
    }
    let event = EventType::from_name(&c.event).ok_or_else(|| {
        format!(
            "condition {:?}: unknown or unmatchable event {:?}",
            c.name,
            bounded_id(&c.event)
        )
    })?;
    for (section, map) in [
        ("match", &c.fields),
        ("process", &c.process),
        ("parent", &c.parent),
    ] {
        if map.len() > MAX_FIELDS {
            return Err(format!(
                "condition {:?}: more than {MAX_FIELDS} `{section}` fields",
                c.name
            ));
        }
    }
    let mut fields = Vec::with_capacity(c.fields.len());
    for (k, MatcherInput(spec)) in &c.fields {
        let f = Field::from_name(k)
            .filter(|f| f.valid_for(event))
            .ok_or_else(|| {
                format!(
                    "condition {:?}: field {:?} does not exist for {}",
                    c.name,
                    bounded_id(k),
                    event.name()
                )
            })?;
        let m = compile(spec, f.norm()).map_err(|e| format!("condition {:?}: {k}: {e}", c.name))?;
        fields.push((f, m));
    }
    let proc_section = |section: &str,
                        map: &BTreeMap<String, MatcherInput>|
     -> Result<Vec<(ProcField, Matcher)>, String> {
        let mut out = Vec::with_capacity(map.len());
        for (k, MatcherInput(spec)) in map {
            let f = ProcField::from_name(k).ok_or_else(|| {
                format!(
                    "condition {:?}: unknown `{section}` attribute {:?}",
                    c.name,
                    bounded_id(k)
                )
            })?;
            let m = compile(spec, f.norm())
                .map_err(|e| format!("condition {:?}: {section}.{k}: {e}", c.name))?;
            out.push((f, m));
        }
        Ok(out)
    };
    let process = proc_section("process", &c.process)?;
    let parent = proc_section("parent", &c.parent)?;
    Ok(Condition {
        name: c.name,
        event,
        scope: c.scope,
        fields,
        process,
        parent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
[[rule]]
id = "B-9001"
name = "Test rule"
attack = ["T1059.001"]
false_positives = ["none known"]
severity = "high"
score = 50

[[rule.condition]]
name = "ps"
event = "process_start"
match.image_name = ["powershell.exe", "pwsh.exe"]
match.command_line = { contains = ["-enc "] }
parent.image_name = "winword.exe"

[rule.tests]
positive = ["pos"]
negative = ["neg"]

[[rule.allow]]
image_name = "admin-tool.exe"
score = 10
reason = "known admin tool"
"#;

    fn parse(s: &str) -> Result<Vec<Rule>, RuleError> {
        parse_rules(s, "<test>")
    }

    #[test]
    fn good_rule_parses() {
        let r = parse(GOOD).unwrap();
        assert_eq!(r.len(), 1);
        let r = &r[0];
        assert_eq!(r.id, "B-9001");
        assert_eq!(r.logic, Logic::Any);
        assert_eq!(r.conditions[0].fields.len(), 2);
        assert_eq!(r.conditions[0].parent.len(), 1);
        assert_eq!(r.score_for(Some("admin-tool.exe")).0, 10);
        assert_eq!(r.score_for(Some("other.exe")), (50, None));
        assert_eq!(r.score_for(None).0, 50);
    }

    fn without(line: &str) -> String {
        GOOD.replace(line, "")
    }

    #[test]
    fn mandatory_fields_are_enforced() {
        for line in [
            "attack = [\"T1059.001\"]\n",
            "false_positives = [\"none known\"]\n",
            "positive = [\"pos\"]\n",
            "negative = [\"neg\"]\n",
            "severity = \"high\"\n",
            "score = 50\n",
            "id = \"B-9001\"\n",
            "name = \"Test rule\"\n",
        ] {
            assert!(
                parse(&without(line)).is_err(),
                "missing {line:?} must be rejected"
            );
        }
        for (from, to) in [
            ("attack = [\"T1059.001\"]", "attack = []"),
            ("attack = [\"T1059.001\"]", "attack = [\"T59\"]"),
            ("positive = [\"pos\"]", "positive = []"),
            ("negative = [\"neg\"]", "negative = []"),
            ("false_positives = [\"none known\"]", "false_positives = []"),
            ("score = 50", "score = 91"),
            ("score = 50", "score = 0"),
            ("id = \"B-9001\"", "id = \"X-1\""),
            ("score = 10", "score = 50"),
            (
                "image_name = \"admin-tool.exe\"",
                "image_name = \"c:\\\\x\\\\a.exe\"",
            ),
            ("event = \"process_start\"", "event = \"lost\""),
            ("match.image_name", "match.path"),
            ("parent.image_name", "parent.bogus"),
            (
                "severity = \"high\"",
                "severity = \"high\"\nunknown_key = 1",
            ),
            ("score = 50", "score = 50\nwindow_secs = 10"),
            (
                "score = 50",
                "score = 50\nlogic = \"all\"\nwindow_secs = 10",
            ),
            (
                "score = 50",
                "score = 50\nlogic = \"at_least\"\nwindow_secs = 10",
            ),
            ("score = 50", "score = 50\ncount = 3"),
        ] {
            let s = GOOD.replace(from, to);
            assert!(parse(&s).is_err(), "{from:?} -> {to:?} must be rejected");
        }
        let dup = format!("{GOOD}\n{}", GOOD.trim_start());
        assert!(parse(&dup).is_err(), "duplicate ids");
        assert!(parse("").is_err(), "no rules");
        assert!(parse("[[rule]]\nid = 'B-1'").is_err());
        let big = " ".repeat(MAX_RULE_FILE_BYTES + 1);
        assert!(parse_rules_bytes(big.as_bytes(), "<t>").is_err());
        assert!(parse_rules_bytes(&[0xff, 0xfe], "<t>").is_err());
    }

    #[test]
    fn distinct_is_validated() {
        let base = GOOD.replace(
            "score = 50",
            "score = 50\nlogic = \"at_least\"\ncount = 3\nwindow_secs = 10",
        );
        let ok = base.replace("count = 3", "count = 3\ndistinct = \"command_line\"");
        let rules = parse(&ok).unwrap();
        assert_eq!(rules[0].distinct, Some(Field::CommandLine));
        for bad in [
            base.replace("count = 3", "count = 3\ndistinct = \"nope\""),
            base.replace("count = 3", "count = 3\ndistinct = \"remote_ip\""),
            base.replace(
                "count = 3",
                "count = 3\ndistinct = \"image\"\ngroup_by = \"image\"",
            ),
            GOOD.replace("score = 50", "score = 50\ndistinct = \"image\""),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn at_least_with_group_by() {
        let s = GOOD
            .replace(
                "score = 50",
                "score = 50\nlogic = \"at_least\"\ncount = 5\nwindow_secs = 30\ngroup_by = \"to_extension\"",
            )
            .replace("event = \"process_start\"", "event = \"file_rename\"")
            .replace(
                "match.image_name = [\"powershell.exe\", \"pwsh.exe\"]\nmatch.command_line = { contains = [\"-enc \"] }",
                "match.extension_changed = true",
            );
        let r = parse(&s).unwrap();
        assert_eq!(r[0].logic, Logic::AtLeast(5));
        assert_eq!(r[0].window, 30 * TICKS_PER_SEC);
        assert_eq!(r[0].group_by, Some(Field::ToExtension));
        let bad = s.replace("group_by = \"to_extension\"", "group_by = \"image_name\"");
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn error_display_names_origin_and_rule() {
        let e = parse(&GOOD.replace("score = 50", "score = 500")).unwrap_err();
        let s = e.to_string();
        assert!(
            s.contains("<test>") && s.contains("B-9001") && s.contains("score"),
            "{s}"
        );
        let e = parse("[[rule]\n").unwrap_err();
        assert!(e.to_string().contains("line"), "{e}");
    }

    #[test]
    fn attack_ids() {
        assert!(valid_attack("T1059"));
        assert!(valid_attack("T1059.001"));
        assert!(!valid_attack("T105"));
        assert!(!valid_attack("T1059.01"));
        assert!(!valid_attack("t1059"));
        assert!(!valid_attack("T1059x001"));
    }

    #[test]
    fn rename_with_unknown_source_has_no_source_fields() {
        let rename = |from: &str| Event {
            time: 1,
            process: crate::event::ProcessKey::NONE,
            thread_id: None,
            kind: EventKind::FileRename {
                from: from.to_owned(),
                to: r"C:\d\a.locked".to_owned(),
            },
            source: crate::event::EventSource::Synthetic,
        };
        let devices = DeviceMap::new();
        let unknown = rename("");
        for f in [Field::From, Field::FromExtension, Field::ExtensionChanged] {
            assert_eq!(f.extract(&unknown, &devices), None, "{f:?}");
        }
        assert_eq!(
            Field::ToExtension.extract(&unknown, &devices).as_deref(),
            Some("locked")
        );
        let known = rename(r"C:\d\a.txt");
        assert_eq!(
            Field::ExtensionChanged.extract(&known, &devices).as_deref(),
            Some("true")
        );
    }
}
