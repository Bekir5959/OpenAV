// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! View models of every screen (Phase 12 WP E4/E5): what the front end draws, computed from
//! the service's answers only. Nothing here invents a value: what the service did not report
//! is left out or said to be unknown. Copy follows the design rules (no exclamation marks, no
//! full stops on labels or buttons, plain words).

use av_core::{SignalSource, Verdict};
use av_ipc::ServiceStatus;
use av_ipc::app::{
    FindingRecord, FindingSummary, FoundBy, HourCounts, MovedBy, ScanItem, ScanKind, ScanPhase,
    ScanState, ScanSummary, Switches, VaultItem,
};
use av_ipc::checks::{CheckGroup, CheckState};
use serde::Serialize;

use crate::format;

/// The decision line's scale (0–120).
pub const SCALE: i32 = 120;

/// The trust line under every alert.
pub const TRUST_LINE: &str =
    "OpenAV will never ask you to call a number, make a payment or download a program.";

/// Where the corresponding source is (AGPL-3.0 §13; About).
pub const SOURCE_URL: &str = "https://github.com/Bekir5959/OpenAV";

/// A verdict word with its colour (`warn`, `danger` or `muted`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Word {
    /// `Malicious`, `Suspicious`, `Not scanned` or `Clean`.
    pub text: &'static str,
    /// `danger`, `warn`, `muted` or `plain`.
    pub tone: &'static str,
}

/// The verdict word of a result.
#[must_use]
pub fn word(verdict: Verdict, complete: bool) -> Word {
    match verdict {
        Verdict::Malicious => Word {
            text: "Malicious",
            tone: "danger",
        },
        Verdict::Suspicious => Word {
            text: "Suspicious",
            tone: "warn",
        },
        Verdict::Clean if !complete => Word {
            text: "Not scanned",
            tone: "muted",
        },
        Verdict::Clean => Word {
            text: "Clean",
            tone: "plain",
        },
    }
}

/// A position on the decision line (0.0–1.0).
fn at(points: i32) -> f64 {
    f64::from(points.clamp(0, SCALE)) / f64::from(SCALE)
}

/// The small decision line of a row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SmallLine {
    /// The score.
    pub score: i32,
    /// Filled share of the track.
    pub fill: f64,
    /// Colour of the fill.
    pub tone: &'static str,
    /// Tick positions (40, 100).
    pub ticks: [f64; 2],
    /// Accessible text.
    pub label: String,
}

/// The small decision line for a score.
#[must_use]
pub fn small_line(score: i32, verdict: Verdict) -> SmallLine {
    SmallLine {
        score,
        fill: at(score),
        tone: word(verdict, true).tone,
        ticks: [at(40), at(100)],
        label: format!("Score {score}; thresholds 40 and 100"),
    }
}

/// One source's part of the large decision line.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Segment {
    /// Source label.
    pub source: &'static str,
    /// Points that counted.
    pub points: i32,
    /// Share of the scale.
    pub width: f64,
    /// Neutral step 1–3.
    pub step: u8,
}

/// The large decision line of a finding.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LargeLine {
    /// The score.
    pub score: i32,
    /// Where the total marker stands.
    pub total_at: f64,
    /// Colour of the total marker.
    pub tone: &'static str,
    /// Per source, in the order of the reasons table.
    pub segments: Vec<Segment>,
    /// Threshold ticks with their labels.
    pub ticks: Vec<(f64, String)>,
    /// Accessible text.
    pub label: String,
}

/// One row of the reasons table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReasonRow {
    /// `signal`, `cap`, `benign`, `decisive` or `info`.
    pub kind: &'static str,
    /// Neutral step of the source (1–3), for the colour square.
    pub step: Option<u8>,
    /// Source label.
    pub source: &'static str,
    /// The engine's explanation (or the cap/decisive sentence).
    pub text: String,
    /// Signal ID.
    pub id: String,
    /// ATT&CK technique IDs.
    pub attack: String,
    /// Points (`25`, `−15`, `—`).
    pub points: String,
}

/// The source label shown in the app.
#[must_use]
pub fn source_label(s: SignalSource) -> &'static str {
    match s {
        SignalSource::Hash => "Hash",
        SignalSource::Yara => "YARA",
        SignalSource::FileType => "File type",
        SignalSource::Archive => "Archive",
        SignalSource::Pe => "PE",
        SignalSource::Signature => "Signature",
        SignalSource::Name => "Name",
        SignalSource::Limits => "Limits",
        SignalSource::Ml => "ML",
        SignalSource::Behavior => "Behaviour",
        SignalSource::Memory => "Memory",
        SignalSource::SignerList => "Signer list",
        SignalSource::Fuzzy => "Fuzzy hash",
        SignalSource::Emulation => "Emulation",
        SignalSource::Capability => "Capability",
        SignalSource::Ransom => "Ransomware",
        SignalSource::Detonation => "Sandbox",
        SignalSource::Llm => "AI analyst",
        SignalSource::Network => "Network",
    }
}

fn number_word(n: usize) -> String {
    const WORDS: [&str; 11] = [
        "no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    ];
    WORDS
        .get(n)
        .map_or_else(|| n.to_string(), |w| (*w).to_string())
}

fn minus(n: i32) -> String {
    format!("\u{2212}{}", n.saturating_abs())
}

fn range_text(score: i32, decisive: bool) -> &'static str {
    if decisive {
        "a decisive signal"
    } else if score >= 100 {
        "100 or more"
    } else if score >= 40 {
        "between 40 and 100"
    } else {
        "below 40"
    }
}

/// The decision line and the reasons table of a finding, from the engine's explanation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Decision {
    /// The large line (`None` when the finding carries no explanation).
    pub line: Option<LargeLine>,
    /// The reasons table.
    pub reasons: Vec<ReasonRow>,
    /// The total row's range text.
    pub range: &'static str,
    /// The total.
    pub score: i32,
    /// Verdict word of the total.
    pub word: Word,
    /// The engine's breakdown was available.
    pub explained: bool,
}

/// Builds the decision line and the reasons table.
#[must_use]
pub fn decision(f: &FindingRecord) -> Decision {
    let w = word(f.summary.verdict, f.summary.complete);
    let Some(x) = &f.explanation else {
        // No breakdown: list the IDs the service recorded and say so.
        let reasons = f
            .summary
            .signals
            .iter()
            .map(|id| ReasonRow {
                kind: "info",
                step: None,
                source: "",
                text: "The engine's breakdown is not available for this finding".into(),
                id: id.clone(),
                attack: String::new(),
                points: "\u{2014}".into(),
            })
            .collect();
        return Decision {
            line: None,
            reasons,
            range: range_text(f.summary.score, false),
            score: f.summary.score,
            word: w,
            explained: false,
        };
    };
    let b = &x.breakdown;
    let decisive = !b.decisive.is_empty();
    // Sources by what counted (largest first), each with a neutral step.
    let mut order: Vec<&av_core::SourceTotal> =
        b.sources.iter().filter(|t| t.counted > 0).collect();
    order.sort_by(|a, b| b.counted.cmp(&a.counted).then(a.source.cmp(&b.source)));
    let step_of = |s: SignalSource| -> Option<u8> {
        order
            .iter()
            .position(|t| t.source == s)
            .and_then(|i| u8::try_from(i % 3).ok())
            .map(|i| i.saturating_add(1))
    };
    let segments: Vec<Segment> = order
        .iter()
        .map(|t| Segment {
            source: source_label(t.source),
            points: t.counted,
            width: at(t.counted),
            step: step_of(t.source).unwrap_or(3),
        })
        .collect();
    let note = |source: SignalSource, id: &str| {
        x.signals.iter().find(|n| n.source == source && n.id == id)
    };
    let mut reasons = Vec::new();
    for t in &order {
        for c in b
            .contributions
            .iter()
            .filter(|c| c.source == t.source && c.points > 0)
        {
            let n = note(c.source, &c.id);
            reasons.push(ReasonRow {
                kind: "signal",
                step: step_of(c.source),
                source: source_label(c.source),
                text: n.map(|n| n.reason.clone()).unwrap_or_default(),
                id: c.id.clone(),
                attack: n.map(|n| n.attack.join(", ")).unwrap_or_default(),
                points: c.points.to_string(),
            });
        }
        if let Some(cap) = t.cap
            && t.raw > t.counted
        {
            let n = b
                .contributions
                .iter()
                .filter(|c| c.source == t.source && c.points > 0)
                .count();
            let label = source_label(t.source);
            reasons.push(ReasonRow {
                kind: "cap",
                step: None,
                source: label,
                text: format!(
                    "{label} source cap {cap}: the {} {label} reasons count {}, not {}",
                    number_word(n),
                    t.counted,
                    t.raw
                ),
                id: String::new(),
                attack: String::new(),
                points: minus(t.raw.saturating_sub(t.counted)),
            });
        }
    }
    let benign: Vec<&av_core::Contribution> =
        b.contributions.iter().filter(|c| c.points < 0).collect();
    for c in &benign {
        let n = note(c.source, &c.id);
        reasons.push(ReasonRow {
            kind: "benign",
            step: None,
            source: source_label(c.source),
            text: n.map(|n| n.reason.clone()).unwrap_or_default(),
            id: c.id.clone(),
            attack: String::new(),
            points: minus(c.points),
        });
    }
    let benign_sum: i32 = benign.iter().map(|c| c.points.saturating_abs()).sum();
    if benign_sum > b.benign_reduction {
        reasons.push(ReasonRow {
            kind: "cap",
            step: None,
            source: "",
            text: format!(
                "Benign signals lower the score by at most {}",
                b.benign_reduction
            ),
            id: String::new(),
            attack: String::new(),
            points: format!("+{}", benign_sum.saturating_sub(b.benign_reduction)),
        });
    }
    // Signals without points (information, harmful without points), once each.
    for n in &x.signals {
        let counted = b
            .contributions
            .iter()
            .any(|c| c.source == n.source && c.id == n.id && c.points != 0);
        if counted
            || reasons
                .iter()
                .any(|r| r.id == n.id && r.source == source_label(n.source))
        {
            continue;
        }
        reasons.push(ReasonRow {
            kind: "info",
            step: None,
            source: source_label(n.source),
            text: n.reason.clone(),
            id: n.id.clone(),
            attack: n.attack.join(", "),
            points: "\u{2014}".into(),
        });
    }
    if decisive {
        reasons.push(ReasonRow {
            kind: "decisive",
            step: None,
            source: "",
            text: format!(
                "{} is decisive on its own: the score is raised to {}",
                b.decisive.join(", "),
                b.malicious_threshold
            ),
            id: String::new(),
            attack: String::new(),
            points: String::new(),
        });
    }
    let line = LargeLine {
        score: x.score,
        total_at: at(x.score),
        tone: word(x.verdict, true).tone,
        segments,
        ticks: vec![
            (
                at(b.suspicious_threshold),
                format!("{} suspicious", b.suspicious_threshold),
            ),
            (
                at(b.malicious_threshold),
                format!("{} malicious", b.malicious_threshold),
            ),
        ],
        label: format!(
            "Score {}; thresholds {} and {}",
            x.score, b.suspicious_threshold, b.malicious_threshold
        ),
    };
    Decision {
        line: Some(line),
        reasons,
        range: range_text(x.score, decisive),
        score: x.score,
        word: word(x.verdict, true),
        explained: true,
    }
}

/// A path as the user knows it: the service reports NT-style paths (`\\?\C:\…`,
/// `\\?\UNC\server\share\…`); shown, they lose the prefix (`C:\…`, `\\server\share\…`).
/// Actions never use this form: they name findings, vault items and scans by id (D-311).
#[must_use]
pub fn display_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = path.strip_prefix("\\\\?\\") {
        rest.to_owned()
    } else {
        path.to_owned()
    }
}

/// The last component of a path (Windows or `/` separators).
#[must_use]
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Everything before the last component.
#[must_use]
pub fn folder(path: &str) -> &str {
    match path.rfind(['\\', '/']) {
        Some(0) => path.get(..1).unwrap_or(""),
        Some(i) => path.get(..i).unwrap_or(""),
        None => "",
    }
}

fn zone_name(zone: u32) -> String {
    match zone {
        0 => "This computer (0)".into(),
        1 => "Local intranet (1)".into(),
        2 => "Trusted sites (2)".into(),
        3 => "Internet (3)".into(),
        4 => "Restricted sites (4)".into(),
        z => format!("Zone {z}"),
    }
}

/// A two-column detail row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detail {
    /// Label.
    pub label: &'static str,
    /// Value.
    pub value: String,
    /// Set in the monospace face (paths, hashes).
    pub mono: bool,
}

/// A finding's record page.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FindingPage {
    /// Identifier.
    pub id: u64,
    /// The window title.
    pub title: String,
    /// Verdict word.
    pub word: Word,
    /// The file name.
    pub name: String,
    /// The full path.
    pub path: String,
    /// Origin, signature and how it was found.
    pub meta: String,
    /// The decision line and reasons.
    pub decision: Decision,
    /// "What this means".
    pub means: String,
    /// "What OpenAV did".
    pub did: String,
    /// Details.
    pub details: Vec<Detail>,
    /// "Move to vault" is possible.
    pub can_vault: bool,
    /// "Trust" is possible.
    pub can_trust: bool,
}

fn found_text(f: &FindingSummary, now: i64, offset: i64) -> String {
    let how = match f.found_by {
        FoundBy::Realtime => "Found by real-time scanning",
        FoundBy::Scan => "Found by a scan",
        FoundBy::Execution => "Found when it was started",
    };
    let when = if format::day_start(f.at, offset) == format::day_start(now, offset) {
        format::clock(f.at, offset)
    } else {
        format!(
            "{} {}",
            format::date(f.at, now, offset),
            format::clock(f.at, offset)
        )
    };
    format!("{how}, {when}")
}

/// What the response means for the user.
fn did_text(f: &FindingRecord) -> String {
    let taken = f.response_taken.as_str();
    if f.summary.trusted {
        "Nothing. An administrator trusted this file's content.".into()
    } else if f.summary.in_vault || taken.starts_with("quarantine ") {
        "Moved it to the vault, where it can't be opened or run.".into()
    } else if taken.starts_with("quarantine failed") {
        "Tried to move it to the vault but couldn't; the file is where it was.".into()
    } else if f.softened.as_deref() == Some("passive mode") {
        "Nothing. You're in passive mode; the file is where it was.".into()
    } else {
        "Reported it. The file is where it was.".into()
    }
}

fn means_text(f: &FindingSummary) -> &'static str {
    match (f.verdict, f.complete) {
        (Verdict::Malicious, _) => {
            "OpenAV is confident this file is harmful. Don't open or run it."
        }
        (Verdict::Suspicious, _) => {
            "This file looks like it could be harmful, but that isn't proven. If you don't know where it came from, don't open it."
        }
        (Verdict::Clean, false) => {
            "OpenAV couldn't scan all of this file, so it isn't counted as clean. Treat it with care."
        }
        (Verdict::Clean, true) => "OpenAV found nothing harmful in this file.",
    }
}

/// Builds a finding's record page.
#[must_use]
pub fn finding_page(f: &FindingRecord, now: i64, offset: i64) -> FindingPage {
    let s = &f.summary;
    let name = file_name(&s.path).to_owned();
    let mut meta = Vec::new();
    match f.zone {
        Some(3) => meta.push("Downloaded from the internet".to_owned()),
        Some(4) => meta.push("From a restricted site".to_owned()),
        _ => {}
    }
    let unsigned = f
        .explanation
        .as_ref()
        .is_some_and(|x| x.signals.iter().any(|n| n.id == "SIG-UNSIGNED"));
    if unsigned {
        meta.push("Unsigned".into());
    }
    meta.push(found_text(s, now, offset));
    let mut details = vec![Detail {
        label: "SHA-256",
        value: f.sha256.clone(),
        mono: true,
    }];
    details.push(Detail {
        label: "Source region",
        value: f.zone.map_or_else(|| "None".to_owned(), zone_name),
        mono: false,
    });
    if let Some(size) = f.size {
        details.push(Detail {
            label: "Size",
            value: format::size(size),
            mono: false,
        });
    }
    if let Some(x) = &f.explanation
        && !x.object.is_empty()
    {
        details.push(Detail {
            label: "Inside",
            value: x.object.replace('/', " / "),
            mono: true,
        });
    }
    details.push(Detail {
        label: "Skipped stage",
        value: if f.reasons.is_empty() {
            "None".into()
        } else {
            f.reasons.join("; ")
        },
        mono: false,
    });
    FindingPage {
        id: s.id,
        title: format!("{name} \\ OpenAV"),
        word: word(s.verdict, s.complete),
        name,
        path: display_path(&s.path),
        meta: meta.join(" \u{b7} "),
        decision: decision(f),
        means: means_text(s).to_owned(),
        did: did_text(f),
        details,
        can_vault: !s.in_vault && s.verdict != Verdict::Clean,
        can_trust: !s.trusted && s.verdict != Verdict::Clean,
    }
}

/// One finding in a list (Overview's "To review", Findings).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FindingRow {
    /// Identifier.
    pub id: u64,
    /// Verdict word.
    pub word: Word,
    /// File name.
    pub name: String,
    /// Folder.
    pub folder: String,
    /// The small decision line.
    pub line: SmallLine,
    /// When.
    pub when: String,
    /// `In the vault`, `Trusted` or empty.
    pub state: &'static str,
    /// Nobody looked at it yet.
    pub unreviewed: bool,
}

/// A finding row.
#[must_use]
pub fn finding_row(f: &FindingSummary, now: i64, offset: i64) -> FindingRow {
    FindingRow {
        id: f.id,
        word: word(f.verdict, f.complete),
        name: file_name(&f.path).to_owned(),
        folder: folder(&display_path(&f.path)).to_owned(),
        line: small_line(f.score, f.verdict),
        when: format::ago(f.at, now, offset),
        state: if f.in_vault {
            "In the vault"
        } else if f.trusted {
            "Trusted"
        } else {
            ""
        },
        unreviewed: !f.reviewed && !f.trusted,
    }
}

/// A daily figure of the Overview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Figure {
    /// The number.
    pub value: String,
    /// What it counts.
    pub label: &'static str,
    /// Colour of the number (`warn`, `danger` or `plain`).
    pub tone: &'static str,
}

/// Today's counters (the hours overlapping the local day).
#[must_use]
pub fn today(hours: &[HourCounts], now: i64, offset: i64) -> HourCounts {
    let start = format::day_start(now, offset);
    hours
        .iter()
        .filter(|h| h.hour.saturating_add(3600) > start)
        .fold(HourCounts::default(), |a, h| HourCounts {
            hour: start,
            scanned: a.scanned.saturating_add(h.scanned),
            suspicious: a.suspicious.saturating_add(h.suspicious),
            malicious: a.malicious.saturating_add(h.malicious),
            not_scanned: a.not_scanned.saturating_add(h.not_scanned),
        })
}

/// The Overview's figures.
#[must_use]
pub fn figures(t: &HourCounts) -> Vec<Figure> {
    vec![
        Figure {
            value: format::count(t.scanned),
            label: if t.scanned == 1 {
                "file scanned today"
            } else {
                "files scanned today"
            },
            tone: "plain",
        },
        Figure {
            value: format::count(t.suspicious),
            label: "suspicious",
            tone: if t.suspicious > 0 { "warn" } else { "plain" },
        },
        Figure {
            value: format::count(t.malicious),
            label: "malicious",
            tone: if t.malicious > 0 { "danger" } else { "plain" },
        },
        Figure {
            value: format::count(t.not_scanned),
            label: "not scanned",
            tone: "plain",
        },
    ]
}

/// A protection layer with a problem, or switched off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionRow {
    /// The layer.
    pub name: &'static str,
    /// Its state.
    pub state: String,
    /// `warn` for a problem, `muted` for off / command line only.
    pub tone: &'static str,
    /// An action: (label, route).
    pub action: Option<(&'static str, &'static str)>,
}

/// The Protection block: rows for problems and switched-off layers, and the sentence naming
/// what runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Protection {
    /// Problems and switched-off layers.
    pub rows: Vec<ProtectionRow>,
    /// "File and USB scanning are running" (empty when nothing runs).
    pub healthy: String,
}

fn component<'a>(s: &'a ServiceStatus, name: &str) -> Option<&'a av_ipc::message::ComponentStatus> {
    s.components.iter().find(|c| c.name == name)
}

fn sentence(items: &[&str]) -> String {
    let mut parts: Vec<String> = items
        .iter()
        .enumerate()
        .map(|(i, s)| {
            // Later items start in lower case, except acronyms ("USB").
            let acronym = s.chars().nth(1).is_some_and(char::is_uppercase);
            if i == 0 || acronym {
                (*s).to_owned()
            } else {
                let mut c = s.chars();
                c.next().map_or_else(String::new, |f| {
                    f.to_lowercase().collect::<String>() + c.as_str()
                })
            }
        })
        .collect();
    match parts.len() {
        0 => String::new(),
        1 => format!("{} is running", parts.remove(0)),
        _ => {
            let last = parts.pop().unwrap_or_default();
            format!("{} and {last} are running", parts.join(", "))
        }
    }
}

/// The Protection block from the status, the switches and the machine posture (`None`: the
/// service did not answer it).
#[must_use]
pub fn protection(
    s: &ServiceStatus,
    sw: &Switches,
    posture: Option<&[av_ipc::checks::Check]>,
) -> Protection {
    let mut rows = Vec::new();
    let mut running: Vec<&str> = Vec::new();
    let mut layer = |name: &'static str,
                     comp: Option<&av_ipc::message::ComponentStatus>,
                     action: Option<(&'static str, &'static str)>,
                     running_name: &'static str,
                     running: &mut Vec<&'static str>| {
        match comp.map(|c| c.state.as_str()) {
            Some("running") => running.push(running_name),
            Some("disabled") => rows.push(ProtectionRow {
                name,
                state: "Off".into(),
                tone: "muted",
                action,
            }),
            Some("degraded") => rows.push(ProtectionRow {
                name,
                state: comp
                    .and_then(|c| c.reason.clone())
                    .map_or_else(|| "Not working".into(), |r| format!("Not working: {r}")),
                tone: "warn",
                action: None,
            }),
            Some(_) => rows.push(ProtectionRow {
                name,
                state: "Starting".into(),
                tone: "muted",
                action: None,
            }),
            None => rows.push(ProtectionRow {
                name,
                state: "Not reported by the service".into(),
                tone: "muted",
                action: None,
            }),
        }
    };
    layer(
        "File scanning",
        component(s, "realtime"),
        None,
        "File scanning",
        &mut running,
    );
    if sw.realtime && sw.devices && component(s, "realtime").is_some_and(|c| c.state == "running") {
        running.push("USB scanning");
    }
    layer(
        "Ransomware and behaviour protection",
        component(s, "guard"),
        Some(("Settings", "settings")),
        "Ransomware protection",
        &mut running,
    );
    layer(
        "Memory scanning",
        component(s, "memscan"),
        None,
        "Memory scanning",
        &mut running,
    );
    layer(
        "Pre-execution checks",
        component(s, "driver"),
        None,
        "Pre-execution checks",
        &mut running,
    );
    // The network monitor (D-321), when the service has one.
    if component(s, "network").is_some() {
        layer(
            "Network monitor",
            component(s, "network"),
            Some(("Settings", "settings")),
            "Network monitor",
            &mut running,
        );
    }
    // Script scanning is the AMSI provider registered with Windows (D-313).
    let script = posture.and_then(|p| p.iter().find(|c| c.id == "script_scanning"));
    match script.map(|c| c.state) {
        Some(CheckState::Ok) => running.push("Script scanning"),
        Some(CheckState::Attention) => rows.push(ProtectionRow {
            name: "Script scanning",
            state: "Not registered".into(),
            tone: "muted",
            action: Some(("Details", "protection")),
        }),
        Some(CheckState::Unknown) => rows.push(ProtectionRow {
            name: "Script scanning",
            state: "Unknown".into(),
            tone: "muted",
            action: Some(("Details", "protection")),
        }),
        None => rows.push(ProtectionRow {
            name: "Script scanning",
            state: "Not reported by the service".into(),
            tone: "muted",
            action: None,
        }),
    }
    // Network services that worms and intruders use (D-313).
    for c in posture.unwrap_or_default() {
        if c.group == CheckGroup::Network && c.state == CheckState::Attention && c.warning {
            rows.push(ProtectionRow {
                name: "Network exposure",
                state: c.title.clone(),
                tone: "warn",
                action: Some(("Details", "protection")),
            });
        }
    }
    // Reading the disk is not free: the Protection page checks the boot records (D-315).
    rows.push(ProtectionRow {
        name: "Boot records",
        state: "Checked on the Protection page".into(),
        tone: "muted",
        action: Some(("Open", "protection")),
    });
    if s.definitions.stale {
        rows.insert(
            0,
            ProtectionRow {
                name: "Definitions",
                state: "Expired".into(),
                tone: "warn",
                action: None,
            },
        );
    }
    if !s.integrity_ok {
        rows.insert(
            0,
            ProtectionRow {
                name: "Self-protection",
                state: "Found a problem".into(),
                tone: "warn",
                action: Some(("Event log", "log")),
            },
        );
    }
    if !s.log.intact {
        rows.insert(
            0,
            ProtectionRow {
                name: "Event log",
                state: "Check failed".into(),
                tone: "warn",
                action: Some(("Event log", "log")),
            },
        );
    }
    Protection {
        rows,
        healthy: sentence(&running),
    }
}

/// A past scan row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanRow {
    /// When it started.
    pub when: String,
    /// What it covered.
    pub scope: String,
    /// `1,284 files · 1 suspicious · 2 not scanned`.
    pub result: String,
    /// How long it took.
    pub duration: String,
}

fn kind_name(kind: ScanKind) -> &'static str {
    match kind {
        ScanKind::Quick => "Quick scan",
        ScanKind::Full => "Full scan",
        ScanKind::Folder => "Folder",
    }
}

/// A past scan.
#[must_use]
pub fn scan_row(s: &ScanSummary, now: i64, offset: i64) -> ScanRow {
    let mut parts = vec![format::files(s.files)];
    if s.suspicious > 0 {
        parts.push(format!("{} suspicious", format::count(s.suspicious)));
    }
    if s.malicious > 0 {
        parts.push(format!("{} malicious", format::count(s.malicious)));
    }
    if s.not_scanned > 0 {
        parts.push(format!("{} not scanned", format::count(s.not_scanned)));
    }
    if s.stopped {
        parts.push("stopped".into());
    }
    ScanRow {
        when: format::stamp(s.started, now, offset),
        scope: match s.kind {
            ScanKind::Folder => display_path(&s.scope),
            k => kind_name(k).to_owned(),
        },
        result: parts.join(" \u{b7} "),
        duration: format::duration(s.ended.saturating_sub(s.started)),
    }
}

/// A vault row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultRow {
    /// Entry identifier.
    pub id: String,
    /// Verdict word (`None` when the entry recorded none).
    pub word: Option<Word>,
    /// File name.
    pub name: String,
    /// Former folder.
    pub folder: String,
    /// When it was moved.
    pub when: String,
    /// `You moved it` or `Moved automatically`.
    pub by: &'static str,
}

/// Unix seconds of an RFC 3339 UTC time (`2026-12-01T14:31:00Z`, optional fraction).
#[must_use]
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |from: usize, to: usize| -> Option<i64> { s.get(from..to)?.parse().ok() };
    if b.get(4) != Some(&b'-') || b.get(10) != Some(&b'T') {
        return None;
    }
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    if !s.ends_with('Z') {
        return None;
    }
    // Days from civil (inverse of format::civil).
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 {
        m.checked_sub(3)?
    } else {
        m.checked_add(9)?
    };
    let doy = (153i64.checked_mul(mp)?.checked_add(2)? / 5)
        .checked_add(d)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    days.checked_mul(86_400)?
        .checked_add(hh.checked_mul(3600)?)?
        .checked_add(mm.checked_mul(60)?)?
        .checked_add(ss)
}

/// A vault row.
#[must_use]
pub fn vault_row(v: &VaultItem, now: i64, offset: i64) -> VaultRow {
    let verdict = match v.verdict.as_str() {
        "malicious" => Some(word(Verdict::Malicious, true)),
        "suspicious" => Some(word(Verdict::Suspicious, true)),
        _ => None,
    };
    VaultRow {
        id: v.id.clone(),
        word: verdict,
        name: file_name(&v.original_path).to_owned(),
        folder: folder(&display_path(&v.original_path)).to_owned(),
        when: parse_rfc3339(&v.quarantined_at).map_or_else(
            || v.quarantined_at.clone(),
            |t| format::stamp(t, now, offset),
        ),
        by: match v.moved_by {
            MovedBy::User => "You moved it",
            MovedBy::Automatic => "Moved automatically",
        },
    }
}

/// A row of a scan's "Needs attention" list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttentionRow {
    /// Verdict word.
    pub word: Word,
    /// File name.
    pub name: String,
    /// Folder.
    pub folder: String,
    /// Why.
    pub reason: String,
    /// Its finding, to open.
    pub finding: Option<u64>,
}

/// The Scan screen.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScanPage {
    /// Selected kind (`quick`, `full`, `folder`).
    pub kind: &'static str,
    /// What is scanned.
    pub scope: String,
    /// `counting`, `running`, `paused`, `done`, `stopped`, `failed`.
    pub phase: &'static str,
    /// Files handled (`1,284`).
    pub done: String,
    /// `/ 1,890 files`, or `Counting files` while counting.
    pub of: String,
    /// Progress share (0–1; 0 while counting).
    pub progress: f64,
    /// The file being scanned.
    pub current: String,
    /// Counters: clean, suspicious, malicious, not scanned.
    pub counters: Vec<Figure>,
    /// Files that need attention.
    pub attention: Vec<AttentionRow>,
    /// More that are not listed.
    pub more: String,
    /// The failure, if any.
    pub error: Option<String>,
}

fn attention_row(i: &ScanItem) -> AttentionRow {
    let w = match i.status.as_str() {
        "malicious" => word(Verdict::Malicious, true),
        "suspicious" => word(Verdict::Suspicious, true),
        _ => word(Verdict::Clean, false),
    };
    AttentionRow {
        word: w,
        name: file_name(&i.path).to_owned(),
        folder: folder(&display_path(&i.path)).to_owned(),
        reason: i.reason.clone(),
        finding: i.finding,
    }
}

/// The Scan screen for a job.
#[must_use]
pub fn scan_page(s: &ScanState) -> ScanPage {
    let phase = match s.phase {
        ScanPhase::Counting => "counting",
        ScanPhase::Running => "running",
        ScanPhase::Paused => "paused",
        ScanPhase::Done => "done",
        ScanPhase::Stopped => "stopped",
        ScanPhase::Failed => "failed",
    };
    let progress = match s.total {
        Some(t) if t > 0 => {
            let done = u32::try_from(s.done.min(t).min(u64::from(u32::MAX))).unwrap_or(u32::MAX);
            let total = u32::try_from(t.min(u64::from(u32::MAX))).unwrap_or(u32::MAX);
            f64::from(done) / f64::from(total.max(1))
        }
        Some(_) => 1.0,
        None => 0.0,
    };
    ScanPage {
        kind: match s.kind {
            ScanKind::Quick => "quick",
            ScanKind::Full => "full",
            ScanKind::Folder => "folder",
        },
        scope: display_path(&s.scope),
        phase,
        done: format::count(s.done),
        of: s.total.map_or_else(
            || "Counting files".to_owned(),
            |t| format!("/ {}", format::files(t)),
        ),
        progress,
        current: display_path(&s.current),
        counters: vec![
            Figure {
                value: format::count(s.clean),
                label: "clean",
                tone: "plain",
            },
            Figure {
                value: format::count(s.suspicious),
                label: "suspicious",
                tone: if s.suspicious > 0 { "warn" } else { "plain" },
            },
            Figure {
                value: format::count(s.malicious),
                label: "malicious",
                tone: if s.malicious > 0 { "danger" } else { "plain" },
            },
            Figure {
                value: format::count(s.not_scanned),
                label: "not scanned",
                tone: "plain",
            },
        ],
        attention: s.attention.iter().map(attention_row).collect(),
        more: if s.attention_more > 0 {
            format!("{} more not listed", format::count(s.attention_more))
        } else {
            String::new()
        },
        error: s.error.clone(),
    }
}

/// One technical field of a log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogField {
    /// Field name.
    pub key: String,
    /// Value (paths in their DOS form).
    pub value: String,
}

/// An event-log row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogRow {
    /// When.
    pub when: String,
    /// `Alarm` or `Warning`.
    pub word: Word,
    /// Record kind (small meta).
    pub kind: String,
    /// A readable title (`A file was detected`).
    pub title: String,
    /// The record's sentence, paths in their DOS form.
    pub detail: String,
    /// The technical fields, for a "Details" disclosure.
    pub fields: Vec<LogField>,
}

/// Text with every NT path prefix (`\\?\`, `\\?\UNC\`) in its DOS form.
#[must_use]
pub fn display_text(s: &str) -> String {
    s.replace("\\\\?\\UNC\\", "\\\\").replace("\\\\?\\", "")
}

/// A readable title for a record kind; unknown kinds read as their words.
#[must_use]
pub fn log_title(kind: &str) -> String {
    let known = match kind {
        "detection.file" => "A file was detected",
        "detection.volume" => "A drive was checked",
        "detection.trusted" => "A trusted file was seen again",
        "behavior.alert" => "Suspicious behaviour",
        "guard.indicator" => "Ransomware-like activity",
        "guard.response" => "Ransomware protection responded",
        "guard.rollback" | "guard.rollback_step" => "Changes were rolled back",
        "memscan.finding" => "Something was found in memory",
        "memscan.incomplete" => "A memory scan was incomplete",
        "net.finding" => "A connection matched an indicator",
        "driver.detection" => "A program was checked before it ran",
        "service.restarted" => "The service was restarted",
        "service.restart_failed" => "The service could not be restarted",
        "service.thread_failed" => "A part of the service failed",
        "component.stalled" => "A protection component stalled",
        "component.restarted" => "A protection component was restarted",
        "tamper.log" => "The event log was changed",
        "tamper.config" => "The configuration was changed outside OpenAV",
        "tamper.binary" | "tamper.definitions" | "tamper.key" | "tamper.data_dir" => {
            "OpenAV's files were changed"
        }
        "tamper.stop_attempt" => "Someone tried to stop OpenAV",
        "tamper.watchdog" => "The watchdog was stopped",
        "tamper.pipe_squat" | "tamper.ipc_server" | "tamper.ipc_client" => {
            "Someone imitated OpenAV's connection"
        }
        "update.rejected" => "An update was refused",
        "update.stale" => "Definitions are out of date",
        "definitions.load_failed" | "definitions.fallback" => "Definitions could not be loaded",
        "realtime.unavailable" | "realtime.not_armed" => "Real-time protection is not running",
        "realtime.unscanned" => "A file could not be scanned",
        "worker.unavailable" => "The scanning worker is not available",
        "vault.deleted" => "A file was deleted from the vault",
        "vault.restored" => "A file was restored from the vault",
        "scan.control_refused" => "A scan could not be changed",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_owned();
    }
    let words = kind.replace(['.', '_'], " ");
    let mut c = words.chars();
    c.next().map_or_else(String::new, |f| {
        f.to_uppercase().collect::<String>() + c.as_str()
    })
}

/// An event-log row from a record.
#[must_use]
pub fn log_row(r: &av_tlog::Record, now: i64, offset: i64) -> LogRow {
    let word = if r.severity == av_tlog::Severity::Alarm {
        Word {
            text: "Alarm",
            tone: "danger",
        }
    } else {
        Word {
            text: "Warning",
            tone: "warn",
        }
    };
    LogRow {
        when: parse_rfc3339(&r.ts).map_or_else(|| r.ts.clone(), |t| format::stamp(t, now, offset)),
        word,
        kind: r.kind.clone(),
        title: log_title(&r.kind),
        detail: display_text(&r.detail),
        fields: r
            .fields
            .iter()
            .map(|(k, v)| LogField {
                key: k.clone(),
                value: display_text(v),
            })
            .collect(),
    }
}

/// A switch of the Settings screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwitchRow {
    /// The `set_switch` name.
    pub key: &'static str,
    /// Title.
    pub title: &'static str,
    /// One hint sentence.
    pub hint: &'static str,
    /// On.
    pub on: bool,
}

/// The four response switches.
#[must_use]
pub fn switch_rows(sw: &Switches) -> Vec<SwitchRow> {
    vec![
        SwitchRow {
            key: "respond",
            title: "Move malicious files to the vault",
            hint: "Only on a Malicious verdict; suspicious files are left to you",
            on: sw.respond,
        },
        SwitchRow {
            key: "terminate",
            title: "Stop malicious processes",
            hint: "Protected Windows processes are never stopped",
            on: sw.terminate,
        },
        SwitchRow {
            key: "rollback",
            title: "Roll back ransomware changes",
            hint: "Keeps backups of changed files and uses disk space",
            on: sw.guard,
        },
        SwitchRow {
            key: "block-network",
            title: "Cut a suspicious process's network access",
            hint: "With the Windows Filtering Platform",
            on: sw.block_network,
        },
        SwitchRow {
            key: "network",
            title: "Watch network connections",
            hint: "Matches connections and DNS against the indicator lists; findings go to the Event log",
            on: sw.network,
        },
    ]
}

/// The About block.
#[must_use]
pub fn about(version: &str, s: Option<&ServiceStatus>) -> Vec<Detail> {
    let definitions = s.map_or_else(
        || "Unknown while the service can't be reached".to_owned(),
        |s| {
            let d = &s.definitions;
            let fp = d.fingerprint.get(..16).unwrap_or(&d.fingerprint).to_owned();
            match d.active {
                Some(n) if d.stale => format!("{fp} \u{b7} signed set {n}, expired"),
                Some(n) => format!("{fp} \u{b7} signed set {n}, signature verified"),
                None => format!("{fp} \u{b7} built into the program"),
            }
        },
    );
    vec![
        Detail {
            label: "Version",
            value: version.to_owned(),
            mono: false,
        },
        Detail {
            label: "Licence",
            value: "GNU AGPL-3.0-or-later".into(),
            mono: false,
        },
        Detail {
            label: "Source code",
            value: SOURCE_URL.trim_start_matches("https://").into(),
            mono: false,
        },
        Detail {
            label: "Definitions",
            value: definitions,
            mono: false,
        },
    ]
}

/// The Malicious-detection alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Alert {
    /// The finding.
    pub id: u64,
    /// Verdict word.
    pub word: Word,
    /// File name.
    pub name: String,
    /// Full path.
    pub path: String,
    /// What it is and what OpenAV did.
    pub text: String,
    /// "Move to vault" is offered.
    pub can_vault: bool,
    /// The trust line.
    pub trust: &'static str,
}

/// The alert for a Malicious finding.
#[must_use]
pub fn alert(f: &FindingRecord) -> Alert {
    let s = &f.summary;
    // What it is: the engine's own explanation of the strongest signal.
    let what = f
        .explanation
        .as_ref()
        .and_then(|x| {
            x.signals
                .iter()
                .filter(|n| n.score > 0)
                .max_by_key(|n| n.score)
                .map(|n| n.reason.trim().trim_end_matches('.').to_owned())
        })
        .filter(|r| !r.is_empty());
    let acted = if s.in_vault || f.response_taken.starts_with("quarantine ") {
        "OpenAV moved the file to the vault."
    } else {
        "OpenAV didn't touch the file."
    };
    Alert {
        id: s.id,
        word: word(s.verdict, s.complete),
        name: file_name(&s.path).to_owned(),
        path: display_path(&s.path),
        text: what.map_or_else(|| acted.to_owned(), |w| format!("{w}. {acted}")),
        can_vault: !s.in_vault && !f.response_taken.starts_with("quarantine "),
        trust: TRUST_LINE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_core::{Confidence, Direction, Policy, Signal};

    fn sig(src: SignalSource, score: i32, id: &str, reason: &str, attack: &[&str]) -> Signal {
        let mut s = Signal::new(
            src,
            Direction::Suspicious,
            Confidence::new(60),
            score,
            id,
            reason,
        );
        s.attack = attack.iter().map(|a| (*a).to_string()).collect();
        s
    }

    /// The design's example: Name 25, PE 25 + 25 (capped at 35), ML 15, an unsigned note.
    fn example() -> FindingRecord {
        let signals = vec![
            sig(
                SignalSource::Name,
                25,
                "NAME-DOUBLE-EXT",
                "A program extension follows a document extension",
                &["T1036.007"],
            ),
            sig(
                SignalSource::Pe,
                25,
                "PE-ICON-MASQUERADE",
                "Its icon closely resembles a document icon",
                &["T1036.008"],
            ),
            sig(
                SignalSource::Pe,
                25,
                "PE-PACKER-SECTION",
                "It has a known packer's section name",
                &["T1027.002"],
            ),
            sig(
                SignalSource::Ml,
                15,
                "ML-MALWARE-MEDIUM",
                "The ML model rates it as moderately similar to malware",
                &[],
            ),
            Signal::info(
                SignalSource::Signature,
                "SIG-UNSIGNED",
                "It has no digital signature",
            ),
        ];
        let (d, breakdown) = av_core::explain(&signals, &Policy::default());
        let notes = signals
            .iter()
            .map(|s| av_core::SignalNote {
                source: s.source,
                id: s.id.clone(),
                direction: s.direction,
                confidence: u8::from(s.confidence),
                score: s.score,
                reason: s.reason.clone(),
                attack: s.attack.clone(),
            })
            .collect();
        FindingRecord {
            summary: FindingSummary {
                id: 4,
                at: 1_796_134_800 - 40 * 60,
                found_by: FoundBy::Realtime,
                path: "C:\\Users\\u\\Downloads\\invoice_nov_2026.pdf.exe".into(),
                verdict: d.verdict,
                score: d.score,
                complete: true,
                reviewed: false,
                trusted: false,
                in_vault: false,
                signals: vec!["NAME-DOUBLE-EXT".into()],
            },
            sha256: "ab".repeat(32),
            size: Some(1_234_567),
            zone: Some(3),
            reasons: Vec::new(),
            explanation: Some(Box::new(av_core::Explanation {
                object: String::new(),
                verdict: d.verdict,
                score: d.score,
                breakdown,
                signals: notes,
            })),
            response_planned: "alert".into(),
            response_taken: "alert".into(),
            softened: Some("passive mode".into()),
            vault_id: None,
            full_path: None,
        }
    }

    const NOW: i64 = 1_796_134_800;

    #[test]
    fn the_record_page_shows_the_engine_arithmetic() {
        let p = finding_page(&example(), NOW, 0);
        assert_eq!(p.title, "invoice_nov_2026.pdf.exe \\ OpenAV");
        assert_eq!(p.word.text, "Suspicious");
        assert_eq!(
            p.meta,
            "Downloaded from the internet \u{b7} Unsigned \u{b7} Found by real-time scanning, 13:40"
        );
        let d = &p.decision;
        assert_eq!(
            (d.score, d.range, d.word.text),
            (75, "between 40 and 100", "Suspicious")
        );
        let line = d.line.as_ref().unwrap();
        let seg: Vec<(&str, i32, u8)> = line
            .segments
            .iter()
            .map(|s| (s.source, s.points, s.step))
            .collect();
        assert_eq!(seg, vec![("PE", 35, 1), ("Name", 25, 2), ("ML", 15, 3)]);
        let sum: i32 = line.segments.iter().map(|s| s.points).sum();
        assert_eq!(sum, 75, "the bar adds up to the score");
        assert!((line.total_at - 75.0 / 120.0).abs() < 1e-9);
        assert_eq!(line.ticks[0].1, "40 suspicious");
        let rows: Vec<(&str, &str, &str)> = d
            .reasons
            .iter()
            .map(|r| (r.kind, r.id.as_str(), r.points.as_str()))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("signal", "PE-ICON-MASQUERADE", "25"),
                ("signal", "PE-PACKER-SECTION", "25"),
                ("cap", "", "\u{2212}15"),
                ("signal", "NAME-DOUBLE-EXT", "25"),
                ("signal", "ML-MALWARE-MEDIUM", "15"),
                ("info", "SIG-UNSIGNED", "\u{2014}"),
            ]
        );
        assert_eq!(
            d.reasons[2].text,
            "PE source cap 35: the two PE reasons count 35, not 50"
        );
        assert_eq!(d.reasons[3].attack, "T1036.007");
        assert_eq!(
            p.did,
            "Nothing. You're in passive mode; the file is where it was."
        );
        assert!(p.can_vault && p.can_trust);
        assert_eq!(p.details[1].value, "Internet (3)");
        assert_eq!(p.details[2].value, "1.2 MB");
    }

    #[test]
    fn findings_without_a_breakdown_say_so() {
        let mut f = example();
        f.explanation = None;
        let d = decision(&f);
        assert!(!d.explained && d.line.is_none());
        assert_eq!(d.reasons[0].id, "NAME-DOUBLE-EXT");
        assert!(d.reasons[0].text.contains("not available"));
    }

    #[test]
    fn decisive_and_benign_rows() {
        let mut eicar = Signal::new(
            SignalSource::Yara,
            Direction::Malicious,
            Confidence::new(100),
            100,
            "EICAR_TEST_FILE",
            "The harmless EICAR antivirus test file.",
        );
        eicar.attack = Vec::new();
        let benign = Signal::new(
            SignalSource::Signature,
            Direction::Benign,
            Confidence::new(90),
            -50,
            "SIG-VALID",
            "Validly signed",
        );
        let signals = vec![eicar, benign];
        let (d, breakdown) = av_core::explain(&signals, &Policy::default());
        let mut f = example();
        f.summary.verdict = d.verdict;
        f.summary.score = d.score;
        let x = f.explanation.as_mut().unwrap();
        x.verdict = d.verdict;
        x.score = d.score;
        x.breakdown = breakdown;
        x.signals.retain(|_| false);
        let dec = decision(&f);
        let kinds: Vec<&str> = dec.reasons.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, vec!["signal", "benign", "cap", "decisive"]);
        assert_eq!(dec.reasons[1].points, "\u{2212}50");
        assert_eq!(dec.reasons[2].points, "+20");
        assert_eq!(dec.range, "a decisive signal");
        assert_eq!(dec.score, 100);
        let a = alert(&f);
        assert_eq!(a.trust, TRUST_LINE);
        assert!(a.text.ends_with("OpenAV didn't touch the file."));
    }

    #[test]
    fn log_rows_read_like_the_app() {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("path".to_owned(), "\\\\?\\D:\\a\\eicar.txt".to_owned());
        fields.insert("sha256".to_owned(), "ab".repeat(32));
        let r = av_tlog::Record {
            seq: 7,
            ts: "2026-12-01T12:00:00Z".into(),
            severity: av_tlog::Severity::Alarm,
            kind: "detection.file".into(),
            source: "realtime".into(),
            detail: "\\\\?\\D:\\a\\eicar.txt is malicious".into(),
            fields,
            lost: 0,
            prev: String::new(),
            mac: String::new(),
        };
        let row = log_row(&r, NOW, 0);
        assert_eq!(row.title, "A file was detected");
        assert_eq!(row.detail, "D:\\a\\eicar.txt is malicious");
        assert_eq!(row.kind, "detection.file");
        assert_eq!(row.fields[0].key, "path");
        assert_eq!(row.fields[0].value, "D:\\a\\eicar.txt");
        assert_eq!(log_title("config.changed"), "Config changed");
        assert_eq!(log_title("x"), "X");
        assert_eq!(display_text("a \\\\?\\UNC\\s\\h b"), "a \\\\s\\h b");
    }

    #[test]
    fn shown_paths_lose_the_nt_prefix() {
        assert_eq!(display_path("\\\\?\\D:\\a\\eicar.txt"), "D:\\a\\eicar.txt");
        assert_eq!(
            display_path("\\\\?\\UNC\\server\\share\\x.exe"),
            "\\\\server\\share\\x.exe"
        );
        assert_eq!(display_path("C:\\plain.exe"), "C:\\plain.exe");
        assert_eq!(display_path("\\\\server\\share"), "\\\\server\\share");
        assert_eq!(display_path("/tmp/x"), "/tmp/x");
        // Only a leading prefix is removed.
        assert_eq!(display_path("C:\\\\?\\x"), "C:\\\\?\\x");

        let mut f = example();
        f.summary.path = "\\\\?\\UNC\\srv\\s\\Downloads\\a.pdf.exe".into();
        assert_eq!(
            finding_page(&f, NOW, 0).path,
            "\\\\srv\\s\\Downloads\\a.pdf.exe"
        );
        assert_eq!(alert(&f).path, "\\\\srv\\s\\Downloads\\a.pdf.exe");
        let row = finding_row(&f.summary, NOW, 0);
        assert_eq!(
            (row.name.as_str(), row.folder.as_str()),
            ("a.pdf.exe", "\\\\srv\\s\\Downloads")
        );
    }

    #[test]
    fn rows_paths_and_figures() {
        assert_eq!(file_name("C:\\a\\b.exe"), "b.exe");
        assert_eq!(folder("C:\\a\\b.exe"), "C:\\a");
        assert_eq!(folder("/x"), "/");
        assert_eq!(folder("x"), "");
        let r = finding_row(&example().summary, NOW, 0);
        assert_eq!(
            (r.word.text, r.when.as_str(), r.unreviewed),
            ("Suspicious", "40 min ago", true)
        );
        assert!((r.line.fill - 0.625).abs() < 1e-9);
        let hours = vec![
            HourCounts {
                hour: NOW - 30 * 3600,
                scanned: 9,
                suspicious: 0,
                malicious: 0,
                not_scanned: 0,
            },
            HourCounts {
                hour: NOW - 3600,
                scanned: 1280,
                suspicious: 1,
                malicious: 0,
                not_scanned: 2,
            },
            HourCounts {
                hour: NOW,
                scanned: 4,
                suspicious: 0,
                malicious: 0,
                not_scanned: 0,
            },
        ];
        let t = today(&hours, NOW, 0);
        let f = figures(&t);
        let shown: Vec<(&str, &str, &str)> = f
            .iter()
            .map(|x| (x.value.as_str(), x.label, x.tone))
            .collect();
        assert_eq!(
            shown,
            vec![
                ("1,284", "files scanned today", "plain"),
                ("1", "suspicious", "warn"),
                ("0", "malicious", "plain"),
                ("2", "not scanned", "plain")
            ]
        );
        assert_eq!(parse_rfc3339("2026-12-01T14:20:00Z"), Some(NOW));
        assert_eq!(parse_rfc3339("2026-12-01T14:20:00.5Z"), Some(NOW));
        assert_eq!(parse_rfc3339("2026-13-01T14:20:00Z"), None);
        assert_eq!(parse_rfc3339("garbage"), None);
        let v = vault_row(
            &VaultItem {
                id: "a1".into(),
                original_path: "C:\\Users\\u\\Downloads\\eicar.com".into(),
                verdict: "malicious".into(),
                quarantined_at: "2026-12-01T14:31:00Z".into(),
                size: 68,
                moved_by: MovedBy::User,
            },
            NOW + 3600,
            0,
        );
        assert_eq!(
            (v.when.as_str(), v.by, v.name.as_str()),
            ("Today 14:31", "You moved it", "eicar.com")
        );
    }

    #[test]
    fn protection_shows_only_problems() {
        let comp = |name: &str, state: &str| av_ipc::message::ComponentStatus {
            name: name.into(),
            state: state.into(),
            ..Default::default()
        };
        let mut s = ServiceStatus {
            integrity_ok: true,
            log: av_ipc::message::LogStatus {
                intact: true,
                ..Default::default()
            },
            components: vec![
                comp("realtime", "running"),
                comp("guard", "disabled"),
                comp("memscan", "disabled"),
                comp("driver", "disabled"),
            ],
            ..Default::default()
        };
        let sw = Switches {
            realtime: true,
            devices: true,
            ..Default::default()
        };
        let p = protection(&s, &sw, None);
        assert_eq!(p.healthy, "File scanning and USB scanning are running");
        let names: Vec<&str> = p.rows.iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            vec![
                "Ransomware and behaviour protection",
                "Memory scanning",
                "Pre-execution checks",
                "Script scanning",
                "Boot records"
            ]
        );
        assert_eq!(p.rows[0].action, Some(("Settings", "settings")));
        assert_eq!(p.rows[3].state, "Not reported by the service");
        assert_eq!(p.rows[4].action, Some(("Open", "protection")));
        // A running network monitor joins the sentence; one that is off is a row.
        let mut with_net = s.clone();
        with_net.components.push(comp("network", "running"));
        assert_eq!(
            protection(&with_net, &sw, None).healthy,
            "File scanning, USB scanning and network monitor are running"
        );
        with_net.components.pop();
        with_net.components.push(comp("network", "disabled"));
        assert!(
            protection(&with_net, &sw, None)
                .rows
                .iter()
                .any(|r| r.name == "Network monitor" && r.state == "Off")
        );

        // With the posture: a registered provider runs; an exposed service is a warning.
        let check = |id: &str, group, state, warning| av_ipc::checks::Check {
            id: id.into(),
            group,
            title: format!("{id} title"),
            state,
            warning,
            detail: String::new(),
        };
        let posture = [
            check(
                "script_scanning",
                CheckGroup::Scripts,
                CheckState::Ok,
                false,
            ),
            check(
                "EXPOSURE-SMB1-SERVER",
                CheckGroup::Network,
                CheckState::Attention,
                true,
            ),
            check(
                "EXPOSURE-SMB-SIGNING-NOT-REQUIRED",
                CheckGroup::Network,
                CheckState::Attention,
                false,
            ),
            check(
                "EXPOSURE-RDP-NO-NLA",
                CheckGroup::Network,
                CheckState::Ok,
                true,
            ),
        ];
        let p = protection(&s, &sw, Some(&posture));
        assert_eq!(
            p.healthy,
            "File scanning, USB scanning and script scanning are running"
        );
        let exposed: Vec<&str> = p
            .rows
            .iter()
            .filter(|r| r.name == "Network exposure")
            .map(|r| r.state.as_str())
            .collect();
        assert_eq!(exposed, ["EXPOSURE-SMB1-SERVER title"]);
        let unregistered = [check(
            "script_scanning",
            CheckGroup::Scripts,
            CheckState::Attention,
            false,
        )];
        let p = protection(&s, &sw, Some(&unregistered));
        assert!(
            p.rows
                .iter()
                .any(|r| r.name == "Script scanning" && r.state == "Not registered")
        );
        s.components[0] = av_ipc::message::ComponentStatus {
            reason: Some("worker pool down".into()),
            ..comp("realtime", "degraded")
        };
        s.definitions.stale = true;
        let p = protection(&s, &sw, None);
        assert_eq!(p.rows[0].name, "Definitions");
        assert!(p.rows.iter().any(|r| r.name == "File scanning"
            && r.tone == "warn"
            && r.state.contains("worker pool down")));
        assert_eq!(p.healthy, "");
    }

    #[test]
    fn scans_and_switches() {
        let s = ScanState {
            id: 1,
            kind: ScanKind::Folder,
            scope: "C:\\Users\\u\\Downloads".into(),
            phase: ScanPhase::Running,
            started: NOW,
            total: Some(1890),
            done: 1284,
            clean: 1270,
            suspicious: 1,
            malicious: 0,
            not_scanned: 13,
            current: "C:\\x\\setup_files.zip".into(),
            attention: vec![ScanItem {
                status: "not_scanned".into(),
                path: "C:\\x\\backup_2025.7z".into(),
                reason: "encrypted archive".into(),
                finding: None,
            }],
            attention_more: 0,
            error: None,
        };
        let p = scan_page(&s);
        assert_eq!(
            (p.done.as_str(), p.of.as_str(), p.phase),
            ("1,284", "/ 1,890 files", "running")
        );
        assert!((p.progress - 1284.0 / 1890.0).abs() < 1e-9);
        assert_eq!(p.attention[0].word.text, "Not scanned");
        let mut counting = s.clone();
        counting.total = None;
        assert_eq!(scan_page(&counting).of, "Counting files");
        let row = scan_row(
            &ScanSummary {
                id: 1,
                kind: ScanKind::Quick,
                scope: String::new(),
                started: NOW,
                ended: NOW + 180,
                files: 1284,
                suspicious: 1,
                malicious: 0,
                not_scanned: 2,
                stopped: false,
            },
            NOW + 600,
            0,
        );
        assert_eq!(
            (
                row.when.as_str(),
                row.scope.as_str(),
                row.result.as_str(),
                row.duration.as_str()
            ),
            (
                "Today 14:20",
                "Quick scan",
                "1,284 files \u{b7} 1 suspicious \u{b7} 2 not scanned",
                "3 min"
            )
        );
        let rows = switch_rows(&Switches {
            guard: true,
            network: true,
            ..Default::default()
        });
        assert_eq!(
            rows.iter()
                .filter(|r| r.on)
                .map(|r| r.key)
                .collect::<Vec<_>>(),
            vec!["rollback", "network"]
        );
        let about = about("0.0.1", None);
        assert_eq!(about[1].value, "GNU AGPL-3.0-or-later");
        assert_eq!(about[2].value, "github.com/Bekir5959/OpenAV");
    }

    #[test]
    fn copy_follows_the_rules() {
        // No exclamation marks anywhere in the app's own text.
        let p = finding_page(&example(), NOW, 0);
        let texts = [p.means, p.did, TRUST_LINE.to_owned()];
        for t in texts {
            assert!(!t.contains('!'), "{t}");
        }
        for r in switch_rows(&Switches::default()) {
            assert!(!r.title.ends_with('.') && !r.hint.ends_with('.') && !r.title.contains('!'));
        }
    }
}
