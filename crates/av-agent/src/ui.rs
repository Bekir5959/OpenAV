// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The tray's platform-independent model (Phase 12 WP A, D-301).
//!
//! The Windows tray (`av-tray`) only renders what this model computes: the icon's health, the
//! tooltip, the notifications and the recent-alerts list. Everything here is testable without a
//! desktop.
//!
//! All text that reaches the user comes from the service's log and status and may be
//! attacker-controlled (file names, command lines, rule details): it is escaped with
//! [`escape`] (control and bidi characters, D-34) and truncated to the shell's
//! UTF-16 buffer sizes at character boundaries. A flood of alarms cannot flood the user: at most
//! [`RATE_MAX`] notifications per [`RATE_WINDOW`], the rest summarised in one notification when
//! the window allows; the icon's alarm state and the recent list still show every alarm. An
//! endpoint served by an unexpected process is always notified (rate limit and pause do not
//! apply).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use av_ipc::ServiceStatus;
use av_tlog::{Record, Severity};

use crate::{Event, escape};

/// Longest notification title in UTF-16 units (`NOTIFYICONDATAW::szInfoTitle` holds 64 with the
/// terminator).
pub const TITLE_MAX: usize = 63;
/// Longest notification body in UTF-16 units (`szInfo`: 256).
pub const BODY_MAX: usize = 255;
/// Longest tooltip in UTF-16 units (`szTip`: 128).
pub const TIP_MAX: usize = 127;
/// Longest line of the recent-alerts list in UTF-16 units.
pub const LINE_MAX: usize = 300;
/// Lines kept in the recent-alerts list.
pub const RECENT_MAX: usize = 50;
/// Notifications shown per [`RATE_WINDOW`] at most (the summary of held-back ones included).
pub const RATE_MAX: usize = 3;
/// The rate-limit window.
pub const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Truncates `s` to at most `max` UTF-16 units, ending with `…` when it was cut; a character is
/// never split.
#[must_use]
pub fn truncate_utf16(s: &str, max: usize) -> String {
    if s.encode_utf16().count() <= max {
        return s.to_owned();
    }
    let mut out = String::new();
    let mut units = 0usize;
    let budget = max.saturating_sub(1);
    for c in s.chars() {
        let n = c.len_utf16();
        if units.saturating_add(n) > budget {
            break;
        }
        units = units.saturating_add(n);
        out.push(c);
    }
    if max > 0 {
        out.push('…');
    }
    out
}

/// What the icon shows, most important first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// The service's endpoint is served by an unexpected process (possible pipe squatting).
    Untrusted(String),
    /// The service cannot be reached.
    Unreachable(String),
    /// Alarms the user has not looked at yet.
    Alarm(u64),
    /// The service runs but reports a problem.
    Degraded(String),
    /// The service runs and reports no problem.
    Protected,
    /// Nothing heard from the service yet.
    Starting,
}

/// The icon for a health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    /// Protected.
    Ok,
    /// Starting or degraded.
    Warning,
    /// Alarm, unreachable or untrusted.
    Error,
}

impl Health {
    /// The icon for this state.
    #[must_use]
    pub fn icon(&self) -> Icon {
        match self {
            Self::Protected => Icon::Ok,
            Self::Starting | Self::Degraded(_) => Icon::Warning,
            Self::Alarm(_) | Self::Unreachable(_) | Self::Untrusted(_) => Icon::Error,
        }
    }

    /// One line for the tooltip and the menu (escaped, not truncated).
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Untrusted(m) => format!(
                "OpenAV: the service endpoint is served by an unexpected process ({})",
                escape(m)
            ),
            Self::Unreachable(m) => format!("OpenAV: service unreachable ({})", escape(m)),
            Self::Alarm(1) => "OpenAV: 1 new alarm".to_owned(),
            Self::Alarm(n) => format!("OpenAV: {n} new alarms"),
            Self::Degraded(m) => format!("OpenAV: protection degraded ({})", escape(m)),
            Self::Protected => "OpenAV: protected".to_owned(),
            Self::Starting => "OpenAV: connecting to the service".to_owned(),
        }
    }
}

/// How urgent a notification is (the shell's info, warning and error balloons).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Information.
    Info,
    /// Warning.
    Warning,
    /// Alarm.
    Alarm,
}

/// A notification ready to show: escaped and within [`TITLE_MAX`] / [`BODY_MAX`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// Urgency.
    pub level: Level,
    /// Title.
    pub title: String,
    /// Body.
    pub body: String,
}

impl Notification {
    fn new(level: Level, title: &str, body: &str) -> Self {
        Self {
            level,
            title: truncate_utf16(title, TITLE_MAX),
            body: truncate_utf16(body, BODY_MAX),
        }
    }
}

/// Why a status poll failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusError {
    /// The service cannot be reached.
    Unreachable(String),
    /// The endpoint is served by an unexpected process.
    Untrusted(String),
    /// The service answered with an error or something that is not a status.
    Refused(String),
}

/// The connection as last observed by the relay or the status poll.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Link {
    Start,
    Up,
    Down(String),
    Untrusted(String),
}

/// The problems a status reports, joined (escaped); `None` when there are none.
#[must_use]
pub fn status_problem(s: &ServiceStatus) -> Option<String> {
    let mut problems = Vec::new();
    if !s.integrity_ok {
        problems.push("the self-protection check found a problem".to_owned());
    }
    if !s.log.intact {
        problems.push("the event log check failed".to_owned());
    }
    if s.definitions.stale {
        problems.push("the definitions have expired".to_owned());
    }
    for c in &s.components {
        if c.state == "degraded" {
            let reason = c.reason.as_deref().unwrap_or("no reason given");
            problems.push(format!(
                "component {} degraded: {}",
                escape(&c.name),
                escape(reason)
            ));
        }
    }
    if problems.is_empty() {
        None
    } else {
        Some(problems.join("; "))
    }
}

/// One line of the recent-alerts list for a record (escaped, at most [`LINE_MAX`]).
#[must_use]
pub fn record_line(r: &Record) -> String {
    let severity = if r.severity == Severity::Alarm {
        "ALARM"
    } else {
        "WARNING"
    };
    let mut line = format!(
        "{} {severity} {}: {}",
        escape(&r.ts),
        escape(&r.kind),
        escape(&r.detail)
    );
    for (k, v) in &r.fields {
        line.push_str(&format!(" {}={}", escape(k), escape(v)));
    }
    truncate_utf16(&line, LINE_MAX)
}

/// The tray's state.
#[derive(Debug)]
pub struct Model {
    link: Link,
    problem: Option<String>,
    status: Option<ServiceStatus>,
    unseen: u64,
    recent: VecDeque<String>,
    sent: VecDeque<Instant>,
    held: u64,
    held_level: Level,
    paused_until: Option<Instant>,
}

impl Default for Model {
    fn default() -> Self {
        Self::new()
    }
}

impl Model {
    /// A model before anything was heard from the service.
    #[must_use]
    pub fn new() -> Self {
        Self {
            link: Link::Start,
            problem: None,
            status: None,
            unseen: 0,
            recent: VecDeque::new(),
            sent: VecDeque::new(),
            held: 0,
            held_level: Level::Info,
            paused_until: None,
        }
    }

    /// The current health (most important state first).
    #[must_use]
    pub fn health(&self) -> Health {
        match &self.link {
            Link::Untrusted(m) => return Health::Untrusted(m.clone()),
            Link::Down(m) => return Health::Unreachable(m.clone()),
            Link::Start | Link::Up => {}
        }
        if self.unseen > 0 {
            return Health::Alarm(self.unseen);
        }
        if let Some(p) = &self.problem {
            return Health::Degraded(p.clone());
        }
        if self.link == Link::Up && self.status.is_some() {
            Health::Protected
        } else {
            Health::Starting
        }
    }

    /// The tooltip (escaped, at most [`TIP_MAX`]).
    #[must_use]
    pub fn tooltip(&self) -> String {
        truncate_utf16(&self.health().line(), TIP_MAX)
    }

    /// The last status received.
    #[must_use]
    pub fn status(&self) -> Option<&ServiceStatus> {
        self.status.as_ref()
    }

    /// The recent-alerts list, newest first (escaped lines).
    pub fn recent(&self) -> impl Iterator<Item = &str> {
        self.recent.iter().rev().map(String::as_str)
    }

    /// The user looked at the recent alerts: the icon leaves the alarm state.
    pub fn acknowledge(&mut self) {
        self.unseen = 0;
    }

    /// Notifications are paused until this instant (`None`: not paused).
    #[must_use]
    pub fn paused_until(&self, now: Instant) -> Option<Instant> {
        self.paused_until.filter(|&u| u > now)
    }

    /// Holds notifications back for `duration` (the icon and the recent list keep updating).
    pub fn pause(&mut self, now: Instant, duration: Duration) {
        self.paused_until = now.checked_add(duration);
    }

    /// Ends a pause; what was held back is summarised by the next [`tick`](Self::tick).
    pub fn resume(&mut self) {
        self.paused_until = None;
    }

    /// A notification could not be shown (no icon in the notification area yet): it is counted
    /// with the held-back ones and summarised by a later [`tick`](Self::tick).
    pub fn requeue(&mut self, n: &Notification) {
        self.held = self.held.saturating_add(1);
        self.held_level = self.held_level.max(n.level);
    }

    /// Applies a relay event; returns the notification to show now, if any.
    pub fn on_event(&mut self, e: &Event, now: Instant) -> Option<Notification> {
        match e {
            Event::Connected { .. } => self.set_link(Link::Up, now),
            Event::Unreachable(m) => self.set_link(Link::Down(m.clone()), now),
            Event::UntrustedServer(m) => self.set_link(Link::Untrusted(m.clone()), now),
            Event::Record(r) => {
                self.push_recent(record_line(r));
                let level = if r.severity == Severity::Alarm {
                    self.unseen = self.unseen.saturating_add(1);
                    Level::Alarm
                } else {
                    Level::Warning
                };
                let title = if level == Level::Alarm {
                    "OpenAV alarm"
                } else {
                    "OpenAV warning"
                };
                let mut body = format!("{}: {}", escape(&r.kind), escape(&r.detail));
                for (k, v) in &r.fields {
                    body.push_str(&format!("\n{}: {}", escape(k), escape(v)));
                }
                self.emit(Notification::new(level, title, &body), now)
            }
            Event::Refused(m) => {
                let line = format!("the service refused a request: {}", escape(m));
                self.push_recent(truncate_utf16(&line, LINE_MAX));
                self.emit(Notification::new(Level::Warning, "OpenAV", &line), now)
            }
            Event::Rotated { since } => {
                // Records (alarms among them) may have been sealed away unseen: say so.
                let line = format!(
                    "records after {since} were sealed into an older log segment before the tray \
                     saw them; `av-cli tlog verify` reads that segment"
                );
                self.push_recent(truncate_utf16(&line, LINE_MAX));
                self.emit(Notification::new(Level::Warning, "OpenAV", &line), now)
            }
            Event::Reset { head } => {
                self.push_recent(format!(
                    "the service's log restarted its numbering (head {head})"
                ));
                None
            }
        }
    }

    /// Applies a status poll; returns the notification to show now, if any.
    pub fn on_status(
        &mut self,
        r: Result<ServiceStatus, StatusError>,
        now: Instant,
    ) -> Option<Notification> {
        match r {
            Ok(s) => {
                let first = self.set_link(Link::Up, now);
                let problem = status_problem(&s);
                self.status = Some(s);
                if problem == self.problem {
                    return first;
                }
                let note = match &problem {
                    Some(p) => {
                        self.push_recent(truncate_utf16(
                            &format!("protection degraded: {p}"),
                            LINE_MAX,
                        ));
                        Some(Notification::new(
                            Level::Warning,
                            "OpenAV: protection degraded",
                            p,
                        ))
                    }
                    None => Some(Notification::new(
                        Level::Info,
                        "OpenAV",
                        "The service reports no problem any more.",
                    )),
                };
                self.problem = problem;
                // A transition of the link and of the problem in one poll: the link's message
                // goes first (it is the more important one); the problem stays in the tooltip.
                match first {
                    Some(n) => Some(n),
                    None => note.and_then(|n| self.emit(n, now)),
                }
            }
            Err(StatusError::Unreachable(m)) => self.set_link(Link::Down(m), now),
            Err(StatusError::Untrusted(m)) => self.set_link(Link::Untrusted(m), now),
            Err(StatusError::Refused(m)) => {
                let line = format!("the service refused the status request: {}", escape(&m));
                self.push_recent(truncate_utf16(&line, LINE_MAX));
                None
            }
        }
    }

    /// Called about once a second: ends an expired pause and, when the rate limit allows,
    /// returns one summary of the notifications held back.
    pub fn tick(&mut self, now: Instant) -> Option<Notification> {
        if self.paused_until.is_some_and(|u| u <= now) {
            self.paused_until = None;
        }
        if self.held == 0 || self.paused_until.is_some() || !self.has_room(now) {
            return None;
        }
        let body = if self.held == 1 {
            "1 more notification was held back; open Recent alerts in the OpenAV menu.".to_owned()
        } else {
            format!(
                "{} more notifications were held back; open Recent alerts in the OpenAV menu.",
                self.held
            )
        };
        let level = self.held_level;
        self.held = 0;
        self.held_level = Level::Info;
        self.sent.push_back(now);
        Some(Notification::new(level, "OpenAV", &body))
    }

    fn set_link(&mut self, link: Link, now: Instant) -> Option<Notification> {
        if link == self.link {
            return None;
        }
        let before = std::mem::replace(&mut self.link, link.clone());
        match link {
            Link::Untrusted(m) => {
                let body = format!(
                    "The service endpoint is served by an unexpected process (possible pipe squatting): {}",
                    escape(&m)
                );
                self.push_recent(truncate_utf16(&format!("ALARM {body}"), LINE_MAX));
                // Always shown: rate limit and pause do not apply to an impostor.
                self.sent.push_back(now);
                Some(Notification::new(
                    Level::Alarm,
                    "OpenAV: untrusted service",
                    &body,
                ))
            }
            Link::Down(m) => {
                let body = format!("The OpenAV service cannot be reached: {}", escape(&m));
                self.push_recent(truncate_utf16(&body, LINE_MAX));
                self.emit(
                    Notification::new(Level::Warning, "OpenAV: service unreachable", &body),
                    now,
                )
            }
            Link::Up if matches!(before, Link::Down(_) | Link::Untrusted(_)) => {
                self.push_recent("connected to the OpenAV service again".to_owned());
                self.emit(
                    Notification::new(Level::Info, "OpenAV", "Connected to the service again."),
                    now,
                )
            }
            Link::Up | Link::Start => None,
        }
    }

    fn push_recent(&mut self, line: String) {
        if self.recent.len() >= RECENT_MAX {
            self.recent.pop_front();
        }
        self.recent.push_back(line);
    }

    fn has_room(&mut self, now: Instant) -> bool {
        while self
            .sent
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= RATE_WINDOW)
        {
            self.sent.pop_front();
        }
        self.sent.len() < RATE_MAX
    }

    fn emit(&mut self, n: Notification, now: Instant) -> Option<Notification> {
        if self.paused_until(now).is_some() || !self.has_room(now) {
            self.held = self.held.saturating_add(1);
            self.held_level = self.held_level.max(n.level);
            return None;
        }
        self.sent.push_back(now);
        Some(n)
    }
}

/// Copies `s` into a NUL-terminated fixed shell buffer (`szTip`, `szInfo`, …), truncated at a
/// character boundary so that the terminator always fits.
#[must_use]
pub fn wide_buf<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    let text = truncate_utf16(s, N.saturating_sub(1));
    for (slot, unit) in out.iter_mut().zip(text.encode_utf16()) {
        *slot = unit;
    }
    out
}

/// `s` as a NUL-terminated UTF-16 string for a Win32 call; an embedded NUL (impossible after
/// [`escape`], which escapes control characters) ends the string early rather than being passed
/// on.
#[must_use]
pub fn wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().take_while(|&u| u != 0).collect();
    v.push(0);
    v
}

/// Menu text: `&` would mark a keyboard mnemonic in a menu item and is doubled.
#[must_use]
pub fn menu_text(s: &str) -> String {
    s.replace('&', "&&")
}

/// A command of the tray menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Show the recent-alerts list (and leave the alarm state).
    Recent,
    /// Hold notifications back for [`PAUSE_FOR`].
    Pause,
    /// End the pause.
    Resume,
    /// Open the settings window (elevated; only when the data directory is known).
    Settings,
    /// Show the version, the licence and where the source is.
    About,
    /// Remove the icon and exit.
    Exit,
}

impl Command {
    /// The menu identifier (never 0: `TrackPopupMenu` returns 0 for "no choice").
    #[must_use]
    pub fn id(self) -> u16 {
        match self {
            Self::Recent => 2,
            Self::Pause => 3,
            Self::Resume => 4,
            Self::About => 5,
            Self::Exit => 6,
            Self::Settings => 7,
        }
    }

    /// The command with this identifier.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        [
            Self::Recent,
            Self::Pause,
            Self::Resume,
            Self::Settings,
            Self::About,
            Self::Exit,
        ]
        .into_iter()
        .find(|c| c.id() == id)
    }
}

/// How long "pause notifications" holds them back.
pub const PAUSE_FOR: Duration = Duration::from_secs(3600);

/// One entry of the tray menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuItem {
    /// A line that cannot be chosen (the status), already in menu syntax.
    Label(String),
    /// A command, its text in menu syntax.
    Command(Command, String),
    /// A separator.
    Separator,
}

/// The tray menu for the model's current state; `settings`: offer the settings window.
#[must_use]
pub fn menu(model: &Model, now: Instant, settings: bool) -> Vec<MenuItem> {
    let pause = if model.paused_until(now).is_some() {
        MenuItem::Command(Command::Resume, "&Resume notifications".into())
    } else {
        MenuItem::Command(Command::Pause, "&Pause notifications for 1 hour".into())
    };
    let mut items = vec![
        MenuItem::Label(menu_text(&truncate_utf16(&model.health().line(), LINE_MAX))),
        MenuItem::Separator,
        MenuItem::Command(Command::Recent, "Recent &alerts…".into()),
        pause,
        MenuItem::Separator,
    ];
    if settings {
        items.push(MenuItem::Command(Command::Settings, "&Settings…".into()));
    }
    items.push(MenuItem::Command(Command::About, "A&bout OpenAV…".into()));
    items.push(MenuItem::Command(Command::Exit, "E&xit".into()));
    items
}

/// One command-line argument quoted for the MSVC `argv` rules (backslashes before a quote and
/// at the end doubled, quotes escaped), so that a path cannot move an argument boundary.
#[must_use]
pub fn quote_arg(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes = backslashes.saturating_add(1),
            '"' => {
                out.push_str(&"\\".repeat(backslashes.saturating_mul(2).saturating_add(1)));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes.saturating_mul(2)));
    out.push('"');
    out
}

/// Most lines the recent-alerts box shows.
pub const RECENT_SHOWN: usize = 20;

/// The text of the recent-alerts box (newest first, every line escaped and bounded).
#[must_use]
pub fn recent_text(model: &Model) -> String {
    let total = model.recent().count();
    if total == 0 {
        return "No warnings or alarms since the tray started.".to_owned();
    }
    let mut lines: Vec<&str> = model.recent().take(RECENT_SHOWN).collect();
    let more;
    if total > RECENT_SHOWN {
        more = format!(
            "({} older lines not shown; `av-cli service alarms` lists the full log.)",
            total.saturating_sub(RECENT_SHOWN)
        );
        lines.push(&more);
    }
    lines.join("\n")
}

/// Where the corresponding source is (AGPL-3.0 §13; shown in the about box).
pub const SOURCE_URL: &str = "https://github.com/Bekir5959/Antivirus";

/// The text of the about box: version, licence, warranty disclaimer and source.
#[must_use]
pub fn about_text(version: &str) -> String {
    format!(
        "OpenAV {version}\n\nThis program is free software, licensed under the GNU Affero General \
         Public License version 3 or later, with an additional permission under section 7 \
         (LICENSE-EXCEPTION). It comes with ABSOLUTELY NO WARRANTY.\n\nCorresponding source: \
         {SOURCE_URL}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_ipc::message::ComponentStatus;

    fn record(seq: u64, severity: &str, detail: &str) -> Record {
        let v = serde_json::json!({
            "seq": seq, "ts": "2026-12-01T00:00:00Z", "severity": severity, "kind": "rt.detection",
            "source": "realtime", "detail": detail,
            "fields": {"path": "C:\\Users\\u\\evil\u{202E}txt.exe\u{1b}[2J"},
            "lost": 0, "prev": "0".repeat(64), "mac": "0".repeat(64)
        });
        serde_json::from_value(v).unwrap()
    }

    fn healthy() -> ServiceStatus {
        ServiceStatus {
            integrity_ok: true,
            log: av_ipc::message::LogStatus {
                intact: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn no_control(s: &str) {
        for c in s.chars() {
            assert!(
                c == '\n' || !c.is_control(),
                "control character {c:?} in {s:?}"
            );
            assert!(
                !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'),
                "bidi character in {s:?}"
            );
        }
    }

    #[test]
    fn truncation_respects_utf16_limits_and_characters() {
        assert_eq!(truncate_utf16("abc", 3), "abc");
        assert_eq!(truncate_utf16("abcd", 3), "ab…");
        assert_eq!(truncate_utf16("abcd", 0), "");
        // U+1F600 is a surrogate pair: never split.
        let s = "a\u{1F600}\u{1F600}b";
        for max in 0..8 {
            let t = truncate_utf16(s, max);
            assert!(t.encode_utf16().count() <= max, "{max}: {t:?}");
            assert!(String::from_utf16(&t.encode_utf16().collect::<Vec<_>>()).is_ok());
        }
        assert_eq!(truncate_utf16(s, 4), "a\u{1F600}…");
        assert_eq!(truncate_utf16(s, 3), "a…");
    }

    #[test]
    fn health_priorities() {
        let t = Instant::now();
        let mut m = Model::new();
        assert_eq!(m.health(), Health::Starting);
        assert_eq!(m.health().icon(), Icon::Warning);
        assert!(
            m.on_status(Ok(healthy()), t).is_none(),
            "first contact is quiet"
        );
        assert_eq!(m.health(), Health::Protected);
        assert_eq!(m.health().icon(), Icon::Ok);

        let mut degraded = healthy();
        degraded.components.push(ComponentStatus {
            name: "guard".into(),
            state: "degraded".into(),
            reason: Some("etw\u{202E}stopped".into()),
            ..Default::default()
        });
        degraded.definitions.stale = true;
        let n = m.on_status(Ok(degraded.clone()), t).unwrap();
        assert_eq!(n.level, Level::Warning);
        no_control(&n.body);
        assert!(n.body.contains("definitions have expired") && n.body.contains("\\u{202E}"));
        assert!(matches!(m.health(), Health::Degraded(_)));
        assert!(
            m.on_status(Ok(degraded), t).is_none(),
            "same problem: no repeat"
        );

        m.on_event(&Event::Record(record(1, "alarm", "x")), t);
        assert_eq!(m.health(), Health::Alarm(1), "alarm over degraded");
        m.on_event(&Event::Record(record(2, "warning", "x")), t);
        assert_eq!(
            m.health(),
            Health::Alarm(1),
            "warnings do not count as alarms"
        );

        // Three notifications in this window already: the next transitions come a window later.
        let t = t + RATE_WINDOW;
        let n = m
            .on_event(&Event::Unreachable("pipe gone".into()), t)
            .unwrap();
        assert_eq!(n.level, Level::Warning);
        assert!(
            matches!(m.health(), Health::Unreachable(_)),
            "unreachable over alarm"
        );
        let n = m
            .on_event(&Event::UntrustedServer("pid 9".into()), t)
            .unwrap();
        assert_eq!(n.level, Level::Alarm);
        assert_eq!(m.health(), Health::Untrusted("pid 9".into()));
        assert_eq!(m.health().icon(), Icon::Error);
        assert!(
            m.on_event(&Event::UntrustedServer("pid 9".into()), t)
                .is_none(),
            "once per interruption"
        );

        // The status poll and the relay report the same interruption once.
        assert!(
            m.on_status(Err(StatusError::Untrusted("pid 9".into())), t)
                .is_none()
        );
        let back = m.on_event(&Event::Connected { head: 3 }, t);
        assert_eq!(back.map(|n| n.level), Some(Level::Info), "back up");
        assert_eq!(m.health(), Health::Alarm(1), "back up, alarm still unseen");
        m.acknowledge();
        assert!(matches!(m.health(), Health::Degraded(_)));
        assert!(
            m.on_status(Ok(healthy()), t + RATE_WINDOW).is_some(),
            "problem cleared"
        );
        assert_eq!(m.health(), Health::Protected);
    }

    #[test]
    fn records_are_escaped_and_bounded() {
        let t = Instant::now();
        let mut m = Model::new();
        let long = format!("{}\u{202E}\n\u{1b}", "x".repeat(1000));
        let n = m
            .on_event(&Event::Record(record(1, "alarm", &long)), t)
            .unwrap();
        assert_eq!(n.title, "OpenAV alarm");
        assert!(n.body.encode_utf16().count() <= BODY_MAX);
        assert!(n.title.encode_utf16().count() <= TITLE_MAX);
        no_control(&n.body);
        let line = m.recent().next().unwrap();
        assert!(line.encode_utf16().count() <= LINE_MAX);
        assert!(!line.chars().any(char::is_control), "{line:?}");
        // The path field with its bidi override and escape sequence.
        let short = m
            .on_event(&Event::Record(record(2, "warning", "short")), t)
            .unwrap();
        assert_eq!(short.level, Level::Warning);
        assert!(
            short
                .body
                .contains("path: C:\\Users\\u\\evil\\u{202E}txt.exe\\u{001B}[2J"),
            "{}",
            short.body
        );
        no_control(&short.body);
        assert!(m.tooltip().encode_utf16().count() <= TIP_MAX);
        let mut u = Model::new();
        u.on_event(&Event::UntrustedServer("y".repeat(500) + "\u{202E}"), t);
        let tip = u.tooltip();
        assert!(tip.encode_utf16().count() <= TIP_MAX);
        assert!(!tip.chars().any(char::is_control));
    }

    #[test]
    fn floods_are_rate_limited_and_summarised() {
        let t = Instant::now();
        let mut m = Model::new();
        m.on_status(Ok(healthy()), t);
        let shown = (0..1000u64)
            .filter_map(|i| m.on_event(&Event::Record(record(i, "alarm", "x")), t))
            .count();
        assert_eq!(shown, RATE_MAX);
        assert_eq!(
            m.health(),
            Health::Alarm(1000),
            "the icon still counts every alarm"
        );
        assert_eq!(m.recent().count(), RECENT_MAX);
        assert!(
            m.tick(t + Duration::from_secs(10)).is_none(),
            "window still full"
        );
        let s = m.tick(t + RATE_WINDOW).unwrap();
        assert_eq!(s.level, Level::Alarm);
        assert!(s.body.starts_with("997 more notifications"), "{}", s.body);
        assert!(m.tick(t + RATE_WINDOW).is_none(), "one summary");
        // Over ten windows of a continuous flood: at most RATE_MAX per window.
        let mut count = 0;
        for w in 1..=10u32 {
            let at = t + RATE_WINDOW * w + Duration::from_secs(1);
            for i in 0..100u64 {
                count += usize::from(
                    m.on_event(&Event::Record(record(i, "alarm", "x")), at)
                        .is_some(),
                );
            }
            count += usize::from(m.tick(at).is_some());
        }
        assert!(count <= RATE_MAX * 10, "{count}");
    }

    #[test]
    fn pause_holds_back_and_resume_summarises() {
        let t = Instant::now();
        let mut m = Model::new();
        m.on_status(Ok(healthy()), t);
        m.pause(t, Duration::from_secs(3600));
        assert!(m.paused_until(t).is_some());
        assert!(
            m.on_event(&Event::Record(record(1, "warning", "x")), t)
                .is_none()
        );
        assert!(
            m.on_event(&Event::Unreachable("gone".into()), t).is_none(),
            "paused"
        );
        // An impostor is always shown.
        assert!(
            m.on_event(&Event::UntrustedServer("pid 7".into()), t)
                .is_some()
        );
        assert!(m.tick(t + Duration::from_secs(5)).is_none(), "still paused");
        m.resume();
        let s = m.tick(t + Duration::from_secs(6)).unwrap();
        assert_eq!(s.level, Level::Warning);
        assert!(s.body.starts_with("2 more notifications"), "{}", s.body);
        // A pause also ends on its own.
        m.pause(t, Duration::from_secs(10));
        m.on_event(&Event::Record(record(2, "alarm", "x")), t);
        assert!(m.tick(t + Duration::from_secs(9)).is_none(), "still paused");
        let s = m.tick(t + Duration::from_secs(11)).unwrap();
        assert!(s.body.starts_with("1 more notification was"), "{}", s.body);
        assert_eq!(m.paused_until(t + Duration::from_secs(11)), None);
        // Three shown in this window (impostor, two summaries): the next waits.
        m.on_event(
            &Event::Record(record(3, "alarm", "x")),
            t + Duration::from_secs(12),
        );
        assert!(m.tick(t + Duration::from_secs(13)).is_none(), "window full");
        assert!(m.tick(t + RATE_WINDOW).is_some());
    }

    #[test]
    fn shell_buffers_and_menus() {
        let b: [u16; 4] = wide_buf("ab\u{1F600}c");
        assert_eq!(b, [u16::from(b'a'), u16::from(b'b'), 0x2026, 0]);
        let b: [u16; 8] = wide_buf("ok");
        assert_eq!(&b[..3], &[u16::from(b'o'), u16::from(b'k'), 0]);
        let b: [u16; 1] = wide_buf("x");
        assert_eq!(b, [0]);
        assert_eq!(wide("a\0b"), vec![u16::from(b'a'), 0]);
        assert_eq!(menu_text("R&D"), "R&&D");

        let t = Instant::now();
        let mut m = Model::new();
        m.on_event(&Event::UntrustedServer("x & y".into()), t);
        let items = menu(&m, t, false);
        assert!(
            !items
                .iter()
                .any(|i| matches!(i, MenuItem::Command(Command::Settings, _)))
        );
        assert!(
            menu(&m, t, true)
                .iter()
                .any(|i| matches!(i, MenuItem::Command(Command::Settings, _)))
        );
        assert!(
            matches!(&items[0], MenuItem::Label(l) if l.contains("x && y")),
            "{items:?}"
        );
        assert!(items.contains(&MenuItem::Command(
            Command::Pause,
            "&Pause notifications for 1 hour".into()
        )));
        m.pause(t, PAUSE_FOR);
        assert!(
            menu(&m, t, false)
                .iter()
                .any(|i| matches!(i, MenuItem::Command(Command::Resume, _)))
        );
        for c in [
            Command::Recent,
            Command::Pause,
            Command::Resume,
            Command::Settings,
            Command::About,
            Command::Exit,
        ] {
            assert_ne!(c.id(), 0);
            assert_eq!(Command::from_id(c.id()), Some(c));
        }
        assert_eq!(Command::from_id(0), None);
        assert_eq!(quote_arg(r"C:\Program Data\x"), r#""C:\Program Data\x""#);
        assert_eq!(quote_arg(r"C:\x\"), r#""C:\x\\""#);
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_arg(""), r#""""#);
        assert!(about_text("1.2.3").contains("Affero") && about_text("1.2.3").contains(SOURCE_URL));
    }

    #[test]
    fn recent_box_is_bounded() {
        let t = Instant::now();
        let mut m = Model::new();
        assert!(recent_text(&m).starts_with("No warnings"));
        for i in 0..30u64 {
            m.on_event(&Event::Record(record(i, "alarm", &format!("n{i}"))), t);
        }
        let text = recent_text(&m);
        assert_eq!(text.lines().count(), RECENT_SHOWN + 1);
        assert!(text.lines().next().unwrap().contains("n29"), "newest first");
        assert!(text.ends_with("lists the full log.)"));
        assert!(!text.chars().any(|c| c != '\n' && c.is_control()));
        let shown = m.on_event(&Event::Record(record(99, "alarm", "x")), t + RATE_WINDOW);
        let n = shown.unwrap();
        m.requeue(&n);
        assert!(
            m.tick(t + RATE_WINDOW * 2)
                .unwrap()
                .body
                .starts_with("28 more")
        );
    }

    #[test]
    fn refusals_and_resets_are_listed() {
        let t = Instant::now();
        let mut m = Model::new();
        let n = m.on_event(&Event::Rotated { since: 41 }, t).unwrap();
        assert_eq!(n.level, Level::Warning);
        assert!(n.body.contains("after 41"));
        assert!(m.recent().next().unwrap().contains("after 41"));
        let mut m = Model::new();
        m.on_event(&Event::Reset { head: 4 }, t);
        assert!(
            m.on_status(Err(StatusError::Refused("denied\u{1b}".into())), t)
                .is_none()
        );
        let lines: Vec<&str> = m.recent().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\\u{001B}"), "{lines:?}");
        assert!(lines[1].contains("head 4"));
    }
}
