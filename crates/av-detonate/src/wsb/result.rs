// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The result file the in-sandbox recorder writes and the host reads (D-424).
//!
//! The sample runs as an administrator inside the sandbox and can write to the output folder,
//! so the host treats `result.json` as **hostile**: [`parse_result`] enforces a byte cap, an
//! exact schema (`deny_unknown_fields`, exact version), a cap on every list (checked while the
//! array is read, so an oversized list is never allocated in full), a byte cap on every string,
//! and validates hashes, addresses, rule ids and ATT&CK ids. Any violation rejects the whole
//! result — the run is then logged as failed; nothing of it becomes a signal. Accepted strings
//! have control and bidi-override characters replaced by `?`.
//!
//! The recorder builds the same types ([`crate::wsb::record`]) and cuts its strings with
//! [`fit`], so an honest result always passes.

use std::fmt;
use std::marker::PhantomData;
use std::net::SocketAddr;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::report::{is_attack_id, is_sha256};
use crate::wsb::job::RUN_SECS_RANGE;

/// Result format version.
pub const RESULT_VERSION: u32 = 1;
/// Default largest result file read by the host.
pub const DEFAULT_MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;
/// Processes kept.
pub const MAX_PROCESSES: usize = 256;
/// File events kept.
pub const MAX_FILES: usize = 512;
/// Registry events kept.
pub const MAX_REGISTRY: usize = 512;
/// Network events kept.
pub const MAX_NETWORK: usize = 256;
/// Behaviour alerts kept.
pub const MAX_ALERTS: usize = 128;
/// ATT&CK ids per alert.
pub const MAX_ALERT_ATTACK: usize = 16;
/// Longest path, key or image text (bytes).
pub const MAX_PATH_TEXT: usize = 520;
/// Longest command line (bytes).
pub const MAX_COMMAND_LINE: usize = 1024;
/// Longest short text: rule names, value names, DNS names, error notes (bytes).
pub const MAX_SHORT_TEXT: usize = 256;
/// Longest rule id.
pub const MAX_RULE_ID: usize = 32;
/// Highest alert score accepted (scores are clamped again when mapped to signals).
pub const MAX_ALERT_SCORE: u16 = 1000;

/// One process of the sample's tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRecord {
    /// Process id.
    pub pid: u32,
    /// Reported parent process id.
    pub parent_pid: u32,
    /// Image path.
    pub image: String,
    /// Command line (cut to [`MAX_COMMAND_LINE`]).
    pub command_line: String,
    /// Exit code, if the process ended during the run.
    #[serde(default)]
    pub exit_code: Option<u32>,
}

/// A file change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    /// Created or opened for writing.
    Create,
    /// Written.
    Write,
    /// Renamed (`to` holds the new path).
    Rename,
    /// Deleted.
    Delete,
}

/// A file event of a tracked process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRecord {
    /// What happened.
    pub op: FileOp,
    /// Acting process.
    pub pid: u32,
    /// Path.
    pub path: String,
    /// New path of a rename.
    #[serde(default)]
    pub to: Option<String>,
}

/// A registry change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryOp {
    /// Key created or opened for writing.
    CreateKey,
    /// Value set.
    SetValue,
    /// Key or value deleted.
    Delete,
}

/// A registry event of a tracked process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRecord {
    /// What happened.
    pub op: RegistryOp,
    /// Acting process.
    pub pid: u32,
    /// Key path.
    pub key: String,
    /// Value name.
    #[serde(default)]
    pub value: Option<String>,
}

/// A network attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkOp {
    /// Outbound connection (`remote`).
    Connect,
    /// DNS query (`name`).
    Dns,
}

/// A network event of a tracked process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRecord {
    /// What happened.
    pub op: NetworkOp,
    /// Acting process.
    pub pid: u32,
    /// Remote address of a connection (`ip:port`).
    #[serde(default)]
    pub remote: Option<String>,
    /// Queried name.
    #[serde(default)]
    pub name: Option<String>,
}

/// The process verdict at the time of an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertVerdict {
    /// Clean.
    Clean,
    /// Suspicious.
    Suspicious,
    /// Malicious.
    Malicious,
}

/// A behaviour alert inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRecord {
    /// Behaviour rule id (`B-0003`).
    pub rule_id: String,
    /// Rule name.
    pub rule_name: String,
    /// Subject process.
    pub pid: u32,
    /// Subject image.
    #[serde(default)]
    pub image: Option<String>,
    /// Whether the subject is the sample or one of its descendants (only these are scored).
    pub in_tree: bool,
    /// The rule's score (after the allow-list).
    pub score: u16,
    /// The subject's verdict over its rule hits.
    pub verdict: AlertVerdict,
    /// ATT&CK ids of the rule.
    #[serde(deserialize_with = "capped::<_, _, MAX_ALERT_ATTACK>")]
    pub attack: Vec<String>,
}

/// Sensor health.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorRecord {
    /// Events consumed.
    pub events: u64,
    /// Events the sensor lost (0 = none known).
    pub lost: u64,
    /// The sensor's or the engine's view was incomplete.
    pub incomplete: bool,
}

/// The whole result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsbResult {
    /// [`RESULT_VERSION`].
    pub v: u32,
    /// SHA-256 of the sample the recorder ran (from the job, checked against the copy).
    pub sample_sha256: String,
    /// Recording time in seconds.
    pub run_secs: u32,
    /// Whether the sample was started.
    pub started: bool,
    /// Why it was not started.
    #[serde(default)]
    pub start_error: Option<String>,
    /// The sample's process id.
    #[serde(default)]
    pub sample_pid: Option<u32>,
    /// Why the sensor failed.
    #[serde(default)]
    pub sensor_error: Option<String>,
    /// The sample's process tree (the sample and its descendants).
    #[serde(deserialize_with = "capped::<_, _, MAX_PROCESSES>")]
    pub processes: Vec<ProcessRecord>,
    /// Processes seen (kept and dropped).
    pub processes_total: u64,
    /// File events of tracked processes.
    #[serde(deserialize_with = "capped::<_, _, MAX_FILES>")]
    pub files: Vec<FileRecord>,
    /// File events seen.
    pub files_total: u64,
    /// Registry events of tracked processes.
    #[serde(deserialize_with = "capped::<_, _, MAX_REGISTRY>")]
    pub registry: Vec<RegistryRecord>,
    /// Registry events seen.
    pub registry_total: u64,
    /// Network attempts of tracked processes.
    #[serde(deserialize_with = "capped::<_, _, MAX_NETWORK>")]
    pub network: Vec<NetworkRecord>,
    /// Network events seen.
    pub network_total: u64,
    /// Behaviour alerts (every process except the recorder; `in_tree` marks the sample's tree).
    #[serde(deserialize_with = "capped::<_, _, MAX_ALERTS>")]
    pub alerts: Vec<AlertRecord>,
    /// Alerts raised.
    pub alerts_total: u64,
    /// Sensor health.
    pub sensor: SensorRecord,
}

impl WsbResult {
    /// An empty result for `sample_sha256` (the recorder fills it in).
    #[must_use]
    pub fn empty(sample_sha256: &str, run_secs: u32) -> Self {
        Self {
            v: RESULT_VERSION,
            sample_sha256: sample_sha256.to_string(),
            run_secs,
            started: false,
            start_error: None,
            sample_pid: None,
            sensor_error: None,
            processes: Vec::new(),
            processes_total: 0,
            files: Vec::new(),
            files_total: 0,
            registry: Vec::new(),
            registry_total: 0,
            network: Vec::new(),
            network_total: 0,
            alerts: Vec::new(),
            alerts_total: 0,
            sensor: SensorRecord::default(),
        }
    }

    /// Whether any list was cut or the view is otherwise incomplete.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        let cut = |kept: usize, total: u64| u64::try_from(kept).unwrap_or(u64::MAX) < total;
        self.sensor.incomplete
            || self.sensor.lost > 0
            || self.sensor_error.is_some()
            || cut(self.processes.len(), self.processes_total)
            || cut(self.files.len(), self.files_total)
            || cut(self.registry.len(), self.registry_total)
            || cut(self.network.len(), self.network_total)
            || cut(self.alerts.len(), self.alerts_total)
    }
}

/// Why a result was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultError {
    /// Larger than the cap.
    TooLarge(usize),
    /// Not the result schema (the parser's message, cleaned and cut).
    Malformed(String),
    /// A field failed validation.
    Invalid(&'static str),
}

impl fmt::Display for ResultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "sandbox result of {n} bytes is larger than the cap"),
            Self::Malformed(e) => write!(f, "malformed sandbox result: {e}"),
            Self::Invalid(what) => write!(f, "invalid sandbox result: {what}"),
        }
    }
}

impl std::error::Error for ResultError {}

/// A JSON array of at most `N` elements; a longer array is an error as soon as element `N + 1`
/// appears (nothing beyond the cap is allocated).
fn capped<'de, D, T, const N: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct V<T, const N: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for V<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "an array of at most {N} elements")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element()? {
                if out.len() >= N {
                    return Err(de::Error::custom(format!("more than {N} elements")));
                }
                out.push(item);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(V::<T, N>(PhantomData))
}

/// Cuts `s` to at most `max` bytes at a character boundary (the recorder's side).
#[must_use]
pub fn fit(s: &str, max: usize) -> String {
    s.get(..s.floor_char_boundary(max))
        .unwrap_or_default()
        .to_string()
}

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
}

/// Checks the length of `s` and replaces control and bidi-override characters.
fn clean(s: &mut String, max: usize, what: &'static str) -> Result<(), ResultError> {
    if s.len() > max {
        return Err(ResultError::Invalid(what));
    }
    if s.chars().any(is_unsafe_char) {
        *s = s
            .chars()
            .map(|c| if is_unsafe_char(c) { '?' } else { c })
            .collect();
    }
    Ok(())
}

fn clean_opt(s: &mut Option<String>, max: usize, what: &'static str) -> Result<(), ResultError> {
    match s {
        Some(s) => clean(s, max, what),
        None => Ok(()),
    }
}

/// Whether `s` is a behaviour rule id: 1..=32 of `[A-Za-z0-9_-]`.
#[must_use]
pub fn is_rule_id(s: &str) -> bool {
    (1..=MAX_RULE_ID).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn total_ok(kept: usize, total: u64) -> bool {
    u64::try_from(kept).is_ok_and(|k| k <= total)
}

/// Parses and validates a result file (at most `max_len` bytes).
///
/// # Errors
/// [`ResultError`]; the whole result is rejected on the first problem.
pub fn parse_result(bytes: &[u8], max_len: usize) -> Result<WsbResult, ResultError> {
    if bytes.len() > max_len {
        return Err(ResultError::TooLarge(bytes.len()));
    }
    let mut r: WsbResult = serde_json::from_slice(bytes).map_err(|e| {
        let mut text = fit(&e.to_string(), 200);
        let _ = clean(&mut text, 200, "error");
        ResultError::Malformed(text)
    })?;
    validate(&mut r)?;
    Ok(r)
}

fn validate(r: &mut WsbResult) -> Result<(), ResultError> {
    if r.v != RESULT_VERSION {
        return Err(ResultError::Invalid("unsupported version"));
    }
    if !is_sha256(&r.sample_sha256) || r.sample_sha256.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ResultError::Invalid("sample_sha256"));
    }
    if !RUN_SECS_RANGE.contains(&r.run_secs) {
        return Err(ResultError::Invalid("run_secs"));
    }
    if r.started == r.start_error.is_some() {
        return Err(ResultError::Invalid("started and start_error disagree"));
    }
    if r.started != r.sample_pid.is_some() {
        return Err(ResultError::Invalid("started and sample_pid disagree"));
    }
    clean_opt(&mut r.start_error, MAX_SHORT_TEXT, "start_error")?;
    clean_opt(&mut r.sensor_error, MAX_SHORT_TEXT, "sensor_error")?;
    if !(total_ok(r.processes.len(), r.processes_total)
        && total_ok(r.files.len(), r.files_total)
        && total_ok(r.registry.len(), r.registry_total)
        && total_ok(r.network.len(), r.network_total)
        && total_ok(r.alerts.len(), r.alerts_total))
    {
        return Err(ResultError::Invalid("a total is smaller than its list"));
    }
    for p in &mut r.processes {
        clean(&mut p.image, MAX_PATH_TEXT, "process image")?;
        clean(&mut p.command_line, MAX_COMMAND_LINE, "command line")?;
    }
    for f in &mut r.files {
        clean(&mut f.path, MAX_PATH_TEXT, "file path")?;
        clean_opt(&mut f.to, MAX_PATH_TEXT, "rename target")?;
        if (f.op == FileOp::Rename) != f.to.is_some() {
            return Err(ResultError::Invalid("rename target"));
        }
    }
    for k in &mut r.registry {
        clean(&mut k.key, MAX_PATH_TEXT, "registry key")?;
        clean_opt(&mut k.value, MAX_SHORT_TEXT, "registry value")?;
    }
    for n in &mut r.network {
        match n.op {
            NetworkOp::Connect => {
                let ok = n.name.is_none()
                    && n.remote
                        .as_deref()
                        .is_some_and(|a| a.len() <= 64 && a.parse::<SocketAddr>().is_ok());
                if !ok {
                    return Err(ResultError::Invalid("connect address"));
                }
            }
            NetworkOp::Dns => {
                if n.remote.is_some() || n.name.is_none() {
                    return Err(ResultError::Invalid("dns name"));
                }
                clean_opt(&mut n.name, MAX_SHORT_TEXT, "dns name")?;
            }
        }
    }
    for a in &mut r.alerts {
        if !is_rule_id(&a.rule_id) {
            return Err(ResultError::Invalid("rule id"));
        }
        if a.score > MAX_ALERT_SCORE {
            return Err(ResultError::Invalid("alert score"));
        }
        if !a.attack.iter().all(|t| is_attack_id(t)) {
            return Err(ResultError::Invalid("ATT&CK id"));
        }
        clean(&mut a.rule_name, MAX_SHORT_TEXT, "rule name")?;
        clean_opt(&mut a.image, MAX_PATH_TEXT, "alert image")?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const H: &str = "ab00000000000000000000000000000000000000000000000000000000000001";

    /// A plausible result: a batch file that starts reg.exe and writes a Run key.
    pub(crate) fn sample() -> WsbResult {
        let mut r = WsbResult::empty(H, 60);
        r.started = true;
        r.sample_pid = Some(100);
        r.processes = vec![
            ProcessRecord {
                pid: 100,
                parent_pid: 50,
                image: r"C:\Windows\System32\cmd.exe".into(),
                command_line: r"cmd.exe /d /c C:\OpenAV\run\sample.bat".into(),
                exit_code: Some(0),
            },
            ProcessRecord {
                pid: 101,
                parent_pid: 100,
                image: r"C:\Windows\System32\reg.exe".into(),
                command_line: r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                exit_code: Some(0),
            },
        ];
        r.processes_total = 2;
        r.files = vec![FileRecord {
            op: FileOp::Rename,
            pid: 100,
            path: r"C:\a.txt".into(),
            to: Some(r"C:\a.txt.locked".into()),
        }];
        r.files_total = 1;
        r.registry = vec![RegistryRecord {
            op: RegistryOp::SetValue,
            pid: 101,
            key: r"\REGISTRY\USER\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            value: Some("OpenAVTest".into()),
        }];
        r.registry_total = 1;
        r.network = vec![
            NetworkRecord {
                op: NetworkOp::Dns,
                pid: 101,
                remote: None,
                name: Some("example.invalid".into()),
            },
            NetworkRecord {
                op: NetworkOp::Connect,
                pid: 101,
                remote: Some("192.0.2.1:443".into()),
                name: None,
            },
        ];
        r.network_total = 2;
        r.alerts = vec![AlertRecord {
            rule_id: "B-0003".into(),
            rule_name: "Run key persistence".into(),
            pid: 101,
            image: Some(r"C:\Windows\System32\reg.exe".into()),
            in_tree: true,
            score: 30,
            verdict: AlertVerdict::Suspicious,
            attack: vec!["T1547.001".into()],
        }];
        r.alerts_total = 1;
        r.sensor = SensorRecord {
            events: 1000,
            lost: 0,
            incomplete: false,
        };
        r
    }

    fn json(r: &WsbResult) -> String {
        serde_json::to_string(r).unwrap()
    }

    #[test]
    fn round_trip() {
        let r = sample();
        assert_eq!(parse_result(json(&r).as_bytes(), 1 << 20).unwrap(), r);
        assert!(!r.incomplete());
        let empty = WsbResult {
            start_error: Some("could not start".into()),
            ..WsbResult::empty(H, 10)
        };
        assert_eq!(
            parse_result(json(&empty).as_bytes(), 1 << 20).unwrap(),
            empty
        );
    }

    #[test]
    fn size_cap_and_schema() {
        let text = json(&sample());
        assert_eq!(
            parse_result(text.as_bytes(), text.len() - 1),
            Err(ResultError::TooLarge(text.len()))
        );
        for bad in [
            "".to_string(),
            "[]".to_string(),
            "null".to_string(),
            text.replacen('}', ",\"extra\":1}", 1),
            text.replacen("\"v\":1", "\"v\":2", 1),
            text.replacen("\"pid\":100", "\"pid\":-1", 1),
            text.replacen("\"op\":\"rename\"", "\"op\":\"chmod\"", 1),
        ] {
            assert!(parse_result(bad.as_bytes(), 1 << 20).is_err(), "{bad}");
        }
    }

    #[test]
    fn list_caps_reject_while_reading() {
        let mut r = sample();
        let one = r.processes[0].clone();
        r.processes = vec![one; MAX_PROCESSES + 1];
        r.processes_total = (MAX_PROCESSES + 1) as u64;
        match parse_result(json(&r).as_bytes(), 1 << 24) {
            Err(ResultError::Malformed(m)) => assert!(m.contains("more than 256"), "{m}"),
            other => panic!("{other:?}"),
        }
        let mut r = sample();
        r.alerts[0].attack = vec!["T1059".into(); MAX_ALERT_ATTACK + 1];
        assert!(parse_result(json(&r).as_bytes(), 1 << 20).is_err());
        // Exactly at the cap is fine.
        let mut r = sample();
        r.files = vec![r.files[0].clone(); MAX_FILES];
        r.files_total = 10_000;
        let parsed = parse_result(json(&r).as_bytes(), 1 << 24).unwrap();
        assert_eq!(parsed.files.len(), MAX_FILES);
        assert!(parsed.incomplete());
    }

    #[test]
    fn field_validation() {
        type Change = Box<dyn Fn(&mut WsbResult)>;
        let cases: Vec<(&str, Change)> = vec![
            ("hash", Box::new(|r| r.sample_sha256 = "x".into())),
            (
                "hash case",
                Box::new(|r| r.sample_sha256 = H.to_uppercase()),
            ),
            ("run_secs", Box::new(|r| r.run_secs = 5)),
            ("started", Box::new(|r| r.start_error = Some("x".into()))),
            ("pid", Box::new(|r| r.sample_pid = None)),
            ("total", Box::new(|r| r.files_total = 0)),
            (
                "image",
                Box::new(|r| r.processes[0].image = "a".repeat(MAX_PATH_TEXT + 1)),
            ),
            (
                "cmdline",
                Box::new(|r| r.processes[0].command_line = "a".repeat(MAX_COMMAND_LINE + 1)),
            ),
            ("rename", Box::new(|r| r.files[0].to = None)),
            ("rule id", Box::new(|r| r.alerts[0].rule_id = "B 1".into())),
            (
                "rule id len",
                Box::new(|r| r.alerts[0].rule_id = "B".repeat(MAX_RULE_ID + 1)),
            ),
            (
                "score",
                Box::new(|r| r.alerts[0].score = MAX_ALERT_SCORE + 1),
            ),
            (
                "attack",
                Box::new(|r| r.alerts[0].attack = vec!["T15471".into()]),
            ),
            (
                "addr",
                Box::new(|r| r.network[1].remote = Some("example.com:80".into())),
            ),
            ("addr none", Box::new(|r| r.network[1].remote = None)),
            ("dns", Box::new(|r| r.network[0].name = None)),
            (
                "dns len",
                Box::new(|r| r.network[0].name = Some("a".repeat(MAX_SHORT_TEXT + 1))),
            ),
        ];
        for (what, change) in cases {
            let mut r = sample();
            change(&mut r);
            assert!(
                matches!(
                    parse_result(json(&r).as_bytes(), 1 << 20),
                    Err(ResultError::Invalid(_))
                ),
                "{what} accepted"
            );
        }
    }

    #[test]
    fn hostile_strings_are_neutralised() {
        let mut r = sample();
        r.processes[0].command_line = "evil\u{1b}[2J\u{202e}gpj.exe\r\n".into();
        r.alerts[0].rule_name = "x\u{0}y".into();
        let parsed = parse_result(json(&r).as_bytes(), 1 << 20).unwrap();
        assert_eq!(parsed.processes[0].command_line, "evil?[2J?gpj.exe??");
        assert_eq!(parsed.alerts[0].rule_name, "x?y");
        // The parser's own error text is cleaned too.
        let bad = json(&sample()).replacen('}', ",\"\u{1b}x\":1}", 1);
        match parse_result(bad.as_bytes(), 1 << 20) {
            Err(ResultError::Malformed(m)) => assert!(!m.chars().any(char::is_control)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn fit_cuts_at_char_boundary() {
        assert_eq!(fit("aé", 2), "a");
        assert_eq!(fit("abc", 10), "abc");
        assert_eq!(fit("", 0), "");
    }
}
