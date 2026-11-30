// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The behaviour engine: consumes [`Event`]s in time order, keeps the [`ProcessTree`] current,
//! evaluates the [`RuleSet`] with bounded per-rule, per-process partial-match state, and turns
//! rule hits into [`Alert`]s carrying an `av_core::Signal` (source `Behavior`) and a per-process
//! verdict from `av_core::decide`.
//!
//! Nothing is dropped silently: out-of-order events, lost events, tree evictions, partial-match
//! evictions, truncated scopes and truncated match lists are all counted in [`Metrics`].

use std::collections::{BTreeMap, HashMap, VecDeque};

use av_core::{Confidence, Decision, Direction, Policy, PolicyError, Signal, SignalSource, decide};
use serde::Serialize;

use crate::event::{Event, EventKind, ProcessKey};
use crate::matcher::DeviceMap;
use crate::rules::{Field, Logic, Rule, RuleSet, Scope, TICKS_PER_SEC};
use crate::tree::{ProcessTree, TreeLimits};

/// Maximum characters of a matched-event summary or an alert reason.
const MAX_SUMMARY_CHARS: usize = 256;

/// Engine bounds and policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    /// Process tree bounds.
    pub tree: TreeLimits,
    /// Partial matches kept per rule (subject × `group_by` value).
    pub max_partials_per_rule: usize,
    /// Matched events kept per alert.
    pub max_matched_events: usize,
    /// Subjects one event may update per condition (scopes `parent` / `ancestor` /
    /// `descendant` can name several).
    pub max_scope_subjects: usize,
    /// Sliding window of the per-process cumulative score, in seconds.
    pub score_window_secs: u64,
    /// Processes with a cumulative score kept at once.
    pub max_scored_processes: usize,
    /// Decision policy (validated by [`Engine::new`]).
    pub policy: Policy,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            tree: TreeLimits::default(),
            max_partials_per_rule: 1024,
            max_matched_events: 16,
            max_scope_subjects: 64,
            score_window_secs: 600,
            max_scored_processes: 4096,
            policy: Policy::default(),
        }
    }
}

/// One event that contributed to an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchedEvent {
    /// The rule condition it matched.
    pub condition: String,
    /// Event time.
    pub time: u64,
    /// The acting process.
    pub process: ProcessKey,
    /// Event kind name.
    pub kind: &'static str,
    /// Bounded, printable summary (image + command line, path, key, …).
    pub summary: String,
}

/// A rule hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Alert {
    /// Rule id.
    pub rule_id: String,
    /// Rule name.
    pub rule_name: String,
    /// Time of the completing event.
    pub time: u64,
    /// The subject process.
    pub subject: ProcessKey,
    /// The subject's image path, if known.
    pub subject_image: Option<String>,
    /// Whether the tree's view of the subject is incomplete.
    pub subject_incomplete: bool,
    /// Matched events (at most [`EngineConfig::max_matched_events`], most recent kept).
    pub matched: Vec<MatchedEvent>,
    /// More events matched than `matched` holds.
    pub matched_truncated: bool,
    /// The signal of this hit (source `Behavior`, the rule's score after the allow-list).
    pub signal: Signal,
    /// The allow-list reason, when the score was reduced.
    pub score_reduced: Option<String>,
    /// The subject's verdict over all rule hits in the score window.
    pub decision: Decision,
}

/// Engine counters (serializable for summaries).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Metrics {
    /// Events consumed.
    pub events: u64,
    /// Events whose time was earlier than a previous event (evaluated at the latest time seen).
    pub out_of_order: u64,
    /// Alerts raised.
    pub alerts: u64,
    /// `Lost` notices received.
    pub lost_notices: u64,
    /// Events the sensors reported lost (sum of `Lost::count`).
    pub lost_events: u64,
    /// Process tree evictions.
    pub tree_evictions: u64,
    /// Placeholder processes created.
    pub placeholders_created: u64,
    /// Partial matches evicted because a rule's state was full.
    pub partial_evictions: u64,
    /// Cumulative-score entries evicted because the score table was full.
    pub score_evictions: u64,
    /// Scope subject lists cut at [`EngineConfig::max_scope_subjects`].
    pub scope_truncated: u64,
    /// Alerts whose matched-event list was cut.
    pub matched_truncated: u64,
    /// Processes currently in the tree.
    pub processes: u64,
    /// Processes whose view is incomplete (placeholders or lost events).
    pub incomplete_processes: u64,
}

/// Why an engine could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineError {
    /// The decision policy is invalid.
    Policy(PolicyError),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy(e) => write!(f, "invalid policy: {e}"),
        }
    }
}

impl std::error::Error for EngineError {}

#[derive(Debug, Clone)]
enum PartialState {
    /// Latest match per condition.
    All(Vec<Option<MatchedEvent>>),
    /// Next condition index, time of the first step, matches so far.
    Sequence {
        next: usize,
        first: u64,
        matched: Vec<MatchedEvent>,
    },
    /// Times of matching events (at most `n`; with `distinct`, one per distinct value, the
    /// latest time each) and the most recent matched events.
    AtLeast {
        times: VecDeque<(u64, String)>,
        recent: VecDeque<MatchedEvent>,
        total: u64,
    },
}

#[derive(Debug, Clone)]
struct Partial {
    updated: u64,
    state: PartialState,
}

#[derive(Debug, Clone, Default)]
struct ProcessScore {
    /// Latest hit per rule index: (time, signal). One entry per rule caps each rule's
    /// contribution at its own score.
    hits: BTreeMap<usize, (u64, Signal)>,
    last: u64,
}

/// Lazily computed, normalized event field values.
struct FieldCache<'a> {
    event: &'a Event,
    devices: &'a DeviceMap,
    values: BTreeMap<Field, Option<String>>,
}

impl FieldCache<'_> {
    fn get(&mut self, f: Field) -> Option<&str> {
        let (event, devices) = (self.event, self.devices);
        self.values
            .entry(f)
            .or_insert_with(|| f.extract(event, devices))
            .as_deref()
    }
}

/// Condition indices, `group_by` value and `distinct` value of one subject's matches.
type Matches = (Vec<usize>, String, String);

/// The behaviour engine. See the module documentation.
#[derive(Debug)]
pub struct Engine {
    rules: RuleSet,
    cfg: EngineConfig,
    tree: ProcessTree,
    partials: Vec<HashMap<(ProcessKey, String), Partial>>,
    scores: HashMap<ProcessKey, ProcessScore>,
    metrics: Metrics,
    last_time: u64,
}

impl Engine {
    /// Builds an engine. `devices` maps NT device prefixes to drive letters for path matching.
    ///
    /// # Errors
    /// An invalid policy.
    pub fn new(rules: RuleSet, cfg: EngineConfig, devices: DeviceMap) -> Result<Self, EngineError> {
        cfg.policy.validate().map_err(EngineError::Policy)?;
        let partials = vec![HashMap::new(); rules.len()];
        Ok(Self {
            tree: ProcessTree::new(cfg.tree, devices),
            rules,
            cfg,
            partials,
            scores: HashMap::new(),
            metrics: Metrics::default(),
            last_time: 0,
        })
    }

    /// The rules.
    #[must_use]
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// The process tree.
    #[must_use]
    pub fn tree(&self) -> &ProcessTree {
        &self.tree
    }

    /// Current counters.
    #[must_use]
    pub fn metrics(&self) -> Metrics {
        let t = self.tree.stats();
        Metrics {
            tree_evictions: t.evictions,
            placeholders_created: t.placeholders_created,
            processes: u64::try_from(t.processes).unwrap_or(u64::MAX),
            incomplete_processes: u64::try_from(t.incomplete).unwrap_or(u64::MAX),
            ..self.metrics
        }
    }

    /// The current verdict of `process` over its rule hits within the score window.
    #[must_use]
    pub fn decision(&self, process: &ProcessKey) -> Decision {
        let signals = self.window_signals(process);
        decide(&signals, &self.cfg.policy)
    }

    /// The behaviour signals of `process` within the score window (one per rule), for callers
    /// that combine them with other sources (the ransomware guard, D-149).
    #[must_use]
    pub fn signals(&self, process: &ProcessKey) -> Vec<Signal> {
        self.window_signals(process)
    }

    fn window_signals(&self, process: &ProcessKey) -> Vec<Signal> {
        let since = self
            .last_time
            .saturating_sub(self.cfg.score_window_secs.saturating_mul(TICKS_PER_SEC));
        self.scores
            .get(process)
            .map(|s| {
                s.hits
                    .values()
                    .filter(|(t, _)| *t >= since)
                    .map(|(_, sig)| sig.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Consumes one event and returns the alerts it completed.
    pub fn process(&mut self, event: &Event) -> Vec<Alert> {
        self.metrics.events = self.metrics.events.saturating_add(1);
        let now = if event.time < self.last_time {
            self.metrics.out_of_order = self.metrics.out_of_order.saturating_add(1);
            self.last_time
        } else {
            event.time
        };
        self.last_time = now;
        self.tree.apply(event);
        if let EventKind::Lost { count, .. } = &event.kind {
            self.metrics.lost_notices = self.metrics.lost_notices.saturating_add(1);
            self.metrics.lost_events = self.metrics.lost_events.saturating_add(*count);
            return Vec::new();
        }

        let mut alerts = Vec::new();
        for r in 0..self.rules.len() {
            // Matching conditions per subject (an event advances a rule at most once per subject).
            let by_subject = self.match_rule(r, event);
            for (subject, conds) in by_subject {
                if let Some(alert) = self.step(r, subject, &conds, event, now) {
                    alerts.push(alert);
                }
            }
        }
        alerts
    }

    /// Conditions of rule `r` matched by `event`, grouped by subject; the value is the list of
    /// condition indices, the `group_by` value and the `distinct` value (empty without one).
    fn match_rule(&mut self, r: usize, event: &Event) -> BTreeMap<ProcessKey, Matches> {
        let mut out: BTreeMap<ProcessKey, Matches> = BTreeMap::new();
        let Some(rule) = self.rules.rules().get(r) else {
            return out;
        };
        let mut cache = FieldCache {
            event,
            devices: self.tree.devices(),
            values: BTreeMap::new(),
        };
        let group = match rule.group_by {
            Some(f) => match cache.get(f) {
                Some(v) => v.to_owned(),
                None => return out,
            },
            None => String::new(),
        };
        let distinct = match rule.distinct {
            Some(f) => match cache.get(f) {
                Some(v) => v.to_owned(),
                None => return out,
            },
            None => String::new(),
        };
        let acting = self.tree.get(&event.process);
        let parent = self.tree.parent(&event.process);
        let creator = self.tree.creator(&event.process);
        let mut scope_truncated = 0u64;
        for (ci, cond) in rule.conditions.iter().enumerate() {
            if !cond.event.matches(&event.kind) {
                continue;
            }
            let fields_ok = cond
                .fields
                .iter()
                .all(|(f, m)| cache.get(*f).is_some_and(|v| m.matches(v)));
            let proc_ok = |list: &[(crate::rules::ProcField, crate::matcher::Matcher)],
                           node: Option<&crate::tree::ProcessNode>| {
                list.is_empty()
                    || node.is_some_and(|n| {
                        list.iter()
                            .all(|(f, m)| f.extract(n).is_some_and(|v| m.matches(&v)))
                    })
            };
            // `parent.*` holds for the reported parent or for the real creator (parent-PID
            // spoofing must not hide an Office parent behind a spoofed explorer.exe).
            let parent_ok = proc_ok(&cond.parent, parent) || proc_ok(&cond.parent, creator);
            if !fields_ok || !proc_ok(&cond.process, acting) || !parent_ok {
                continue;
            }
            let mut subjects = match cond.scope {
                Scope::SelfProcess => vec![event.process],
                Scope::Child => acting.and_then(|n| n.parent).into_iter().collect(),
                Scope::Descendant => self.tree.ancestors(&event.process),
                Scope::Parent => self.tree.children(&event.process),
                Scope::Ancestor => self.tree.descendants(&event.process),
            };
            subjects.retain(|s| *s != ProcessKey::NONE);
            if subjects.len() > self.cfg.max_scope_subjects {
                subjects.truncate(self.cfg.max_scope_subjects);
                scope_truncated = scope_truncated.saturating_add(1);
            }
            for s in subjects {
                out.entry(s)
                    .or_insert_with(|| (Vec::new(), group.clone(), distinct.clone()))
                    .0
                    .push(ci);
            }
        }
        self.metrics.scope_truncated = self.metrics.scope_truncated.saturating_add(scope_truncated);
        out
    }

    /// Advances rule `r` for `subject` with the matching condition indices; returns an alert when
    /// the rule completes.
    fn step(
        &mut self,
        r: usize,
        subject: ProcessKey,
        (conds, group, distinct): &Matches,
        event: &Event,
        now: u64,
    ) -> Option<Alert> {
        let rule = self.rules.rules().get(r)?;
        let first = *conds.first()?;
        let matched_for = |ci: usize| MatchedEvent {
            condition: rule
                .conditions
                .get(ci)
                .map(|c| c.name.clone())
                .unwrap_or_default(),
            time: now,
            process: event.process,
            kind: event.kind.name(),
            summary: summarize(event),
        };
        let max_matched = self.cfg.max_matched_events.max(1);
        let since = now.saturating_sub(rule.window);
        let completed: Option<(Vec<MatchedEvent>, bool)> = match rule.logic {
            Logic::Any => Some((vec![matched_for(first)], false)),
            logic => {
                let n_conds = rule.conditions.len();
                let key = (subject, group.clone());
                let map = self.partials.get_mut(r)?;
                if logic == Logic::Sequence && !map.contains_key(&key) && !conds.contains(&0) {
                    // A later step without a first step starts nothing.
                    return None;
                }
                if !map.contains_key(&key) && map.len() >= self.cfg.max_partials_per_rule.max(1) {
                    map.retain(|_, p| p.updated >= since);
                    if map.len() >= self.cfg.max_partials_per_rule.max(1) {
                        let oldest = map
                            .iter()
                            .min_by_key(|(k, p)| (p.updated, (*k).clone()))
                            .map(|(k, _)| k.clone());
                        if let Some(k) = oldest {
                            map.remove(&k);
                            self.metrics.partial_evictions =
                                self.metrics.partial_evictions.saturating_add(1);
                        }
                    }
                }
                let partial = map.entry(key.clone()).or_insert_with(|| Partial {
                    updated: now,
                    state: match logic {
                        Logic::All => PartialState::All(vec![None; n_conds]),
                        Logic::Sequence => PartialState::Sequence {
                            next: 0,
                            first: now,
                            matched: Vec::new(),
                        },
                        _ => PartialState::AtLeast {
                            times: VecDeque::new(),
                            recent: VecDeque::new(),
                            total: 0,
                        },
                    },
                });
                partial.updated = now;
                let done = match (&mut partial.state, logic) {
                    (PartialState::All(slots), _) => {
                        for &ci in conds {
                            if let Some(slot) = slots.get_mut(ci) {
                                *slot = Some(matched_for(ci));
                            }
                        }
                        slots
                            .iter()
                            .all(|s| s.as_ref().is_some_and(|m| m.time >= since))
                            .then(|| (slots.iter().flatten().cloned().collect(), false))
                    }
                    (
                        PartialState::Sequence {
                            next,
                            first: started,
                            matched,
                        },
                        _,
                    ) => {
                        if *next > 0 && *started < since {
                            *next = 0;
                            matched.clear();
                        }
                        if conds.contains(next) {
                            if *next == 0 {
                                *started = now;
                            }
                            matched.push(matched_for(*next));
                            *next = next.saturating_add(1);
                        } else if *next == 1 && conds.contains(&0) {
                            // Only the first step was seen: a newer first step keeps more of
                            // the window for the rest of the sequence.
                            *started = now;
                            matched.clear();
                            matched.push(matched_for(0));
                        }
                        (*next >= n_conds).then(|| (std::mem::take(matched), false))
                    }
                    (
                        PartialState::AtLeast {
                            times,
                            recent,
                            total,
                        },
                        Logic::AtLeast(n),
                    ) => {
                        let n = usize::try_from(n).unwrap_or(usize::MAX);
                        while times.front().is_some_and(|(t, _)| *t < since) {
                            times.pop_front();
                        }
                        if times.is_empty() {
                            recent.clear();
                            *total = 0;
                        }
                        if rule.distinct.is_some() {
                            // A repeated value refreshes its time instead of counting again.
                            times.retain(|(_, v)| v != distinct);
                        }
                        times.push_back((now, distinct.clone()));
                        while times.len() > n {
                            times.pop_front();
                        }
                        recent.push_back(matched_for(first));
                        while recent.len() > max_matched {
                            recent.pop_front();
                        }
                        *total = total.saturating_add(1);
                        (times.len() >= n).then(|| {
                            let truncated =
                                *total > u64::try_from(recent.len()).unwrap_or(u64::MAX);
                            (recent.iter().cloned().collect(), truncated)
                        })
                    }
                    (PartialState::AtLeast { .. }, _) => None,
                };
                if done.is_some() {
                    map.remove(&key);
                }
                done
            }
        };
        let (mut matched, mut truncated) = completed?;
        if matched.len() > max_matched {
            let cut = matched.len().saturating_sub(max_matched);
            matched.drain(..cut);
            truncated = true;
        }
        let rule = self.rules.rules().get(r)?.clone();
        Some(self.raise(r, &rule, subject, matched, truncated, now))
    }

    fn raise(
        &mut self,
        r: usize,
        rule: &Rule,
        subject: ProcessKey,
        matched: Vec<MatchedEvent>,
        truncated: bool,
        now: u64,
    ) -> Alert {
        let node = self.tree.get(&subject);
        let subject_image = node.and_then(|n| n.image.clone());
        let subject_incomplete = node.is_none_or(|n| n.incomplete());
        let (score, reduced) = rule.score_for(node.and_then(|n| n.image_name()));
        let reduced = reduced.map(str::to_owned);
        let conds: Vec<&str> = matched.iter().map(|m| m.condition.as_str()).collect();
        let mut reason = format!(
            "{} (pid {}, {}); matched {}",
            rule.name,
            subject.pid,
            subject_image.as_deref().unwrap_or("unknown image"),
            conds.join(", ")
        );
        if let Some(why) = &reduced {
            reason.push_str("; score reduced: ");
            reason.push_str(why);
        }
        let mut signal = Signal::new(
            SignalSource::Behavior,
            Direction::Suspicious,
            Confidence::new(rule.severity.confidence()),
            score,
            rule.id.clone(),
            printable(&reason, MAX_SUMMARY_CHARS * 2),
        );
        signal.attack.clone_from(&rule.attack);

        // Cumulative per-process score: latest hit per rule, sliding window, bounded table.
        if !self.scores.contains_key(&subject)
            && self.scores.len() >= self.cfg.max_scored_processes.max(1)
        {
            let oldest = self
                .scores
                .iter()
                .min_by_key(|(k, s)| (s.last, **k))
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.scores.remove(&k);
                self.metrics.score_evictions = self.metrics.score_evictions.saturating_add(1);
            }
        }
        let window = self.cfg.score_window_secs.saturating_mul(TICKS_PER_SEC);
        let entry = self.scores.entry(subject).or_default();
        entry.hits.insert(r, (now, signal.clone()));
        entry.last = now;
        let since = now.saturating_sub(window);
        entry.hits.retain(|_, (t, _)| *t >= since);
        let decision = self.decision(&subject);

        self.metrics.alerts = self.metrics.alerts.saturating_add(1);
        if truncated {
            self.metrics.matched_truncated = self.metrics.matched_truncated.saturating_add(1);
        }
        Alert {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            time: now,
            subject,
            subject_image,
            subject_incomplete,
            matched,
            matched_truncated: truncated,
            signal,
            score_reduced: reduced,
            decision,
        }
    }
}

/// Cuts to `max` characters and replaces control characters, so untrusted strings are safe to
/// print in one line.
fn printable(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn summarize(event: &Event) -> String {
    use EventKind as K;
    let s = match &event.kind {
        K::ProcessStart {
            image,
            command_line,
            ..
        } => format!("{image} | {command_line}"),
        K::ProcessStop { exit_code } => format!("exit {exit_code:?}"),
        K::ImageLoad { path }
        | K::FileCreate { path }
        | K::FileWrite { path }
        | K::FileDelete { path } => path.clone(),
        K::FileRename { from, to } => format!("{from} -> {to}"),
        K::RegistryCreateKey { key } => key.clone(),
        K::RegistrySetValue { key, value, .. } => format!("{key} : {value}"),
        K::RegistryDelete { key, value } => format!("{key} : {}", value.as_deref().unwrap_or("")),
        K::NetworkConnect { remote, .. } => remote.to_string(),
        K::DnsQuery { name } => name.clone(),
        K::Lost { reason, .. } => reason.clone(),
    };
    printable(&s, MAX_SUMMARY_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::EventSource;
    use crate::rules::parse_rules;
    use av_core::Verdict;

    const S: u64 = TICKS_PER_SEC;

    fn rule(id: &str, extra: &str, conditions: &str) -> String {
        format!(
            "[[rule]]\nid = \"{id}\"\nname = \"rule {id}\"\nattack = [\"T1059\"]\n\
             false_positives = [\"none known\"]\nseverity = \"high\"\nscore = 60\n{extra}\n\
             {conditions}\n[rule.tests]\npositive = [\"p\"]\nnegative = [\"n\"]\n"
        )
    }

    fn cond(name: &str, event: &str, body: &str) -> String {
        format!("[[rule.condition]]\nname = \"{name}\"\nevent = \"{event}\"\n{body}\n")
    }

    fn engine_with(toml: &str, cfg: EngineConfig) -> Engine {
        let rules = RuleSet::new(parse_rules(toml, "<t>").unwrap()).unwrap();
        Engine::new(rules, cfg, DeviceMap::new()).unwrap()
    }

    fn engine(toml: &str) -> Engine {
        engine_with(toml, EngineConfig::default())
    }

    fn k(pid: u32) -> ProcessKey {
        ProcessKey {
            pid,
            start_time: u64::from(pid),
        }
    }

    fn ev(t: u64, p: ProcessKey, kind: EventKind) -> Event {
        Event {
            time: t,
            process: p,
            thread_id: None,
            kind,
            source: EventSource::Synthetic,
        }
    }

    fn start(t: u64, pid: u32, parent: u32, image: &str) -> Event {
        ev(
            t,
            k(pid),
            EventKind::ProcessStart {
                parent: k(parent),
                image: image.into(),
                command_line: image.into(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
        )
    }

    fn write(t: u64, pid: u32, path: &str) -> Event {
        ev(t, k(pid), EventKind::FileWrite { path: path.into() })
    }

    fn run(e: &mut Engine, events: &[Event]) -> Vec<Alert> {
        events.iter().flat_map(|x| e.process(x)).collect()
    }

    fn ab_rule(logic: &str) -> String {
        rule(
            "B-1",
            &format!("logic = \"{logic}\"\nwindow_secs = 10"),
            &(cond("a", "file_write", "match.file_name = \"a.txt\"")
                + &cond("b", "file_write", "match.file_name = \"b.txt\"")),
        )
    }

    #[test]
    fn all_fires_in_any_order_within_window_only() {
        let mut e = engine(&ab_rule("all"));
        let a = run(&mut e, &[write(S, 1, "b.txt"), write(2 * S, 1, "A.TXT")]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule_id, "B-1");
        assert_eq!(a[0].subject, k(1));
        assert_eq!(a[0].matched.len(), 2);
        assert_eq!(a[0].signal.source, SignalSource::Behavior);
        assert_eq!(a[0].signal.attack, vec!["T1059".to_string()]);
        // Too far apart: no alert; a different process does not complete it either.
        let mut e = engine(&ab_rule("all"));
        assert!(run(&mut e, &[write(S, 1, "a.txt"), write(20 * S, 1, "b.txt")]).is_empty());
        assert!(run(&mut e, &[write(21 * S, 2, "a.txt")]).is_empty());
        assert_eq!(run(&mut e, &[write(22 * S, 1, "a.txt")]).len(), 1);
    }

    #[test]
    fn sequence_requires_order_and_window() {
        let mut e = engine(&ab_rule("sequence"));
        assert!(run(&mut e, &[write(S, 1, "b.txt"), write(2 * S, 1, "a.txt")]).is_empty());
        assert_eq!(run(&mut e, &[write(3 * S, 1, "b.txt")]).len(), 1);
        let mut e = engine(&ab_rule("sequence"));
        assert!(run(&mut e, &[write(S, 1, "a.txt"), write(30 * S, 1, "b.txt")]).is_empty());
        // A newer first step restarts the window.
        let a = run(
            &mut e,
            &[write(40 * S, 1, "a.txt"), write(45 * S, 1, "b.txt")],
        );
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].matched[0].time, 40 * S);
    }

    #[test]
    fn any_and_at_least_with_group_by() {
        let mut e = engine(&rule(
            "B-2",
            "",
            &cond("w", "file_write", "match.extension = \".locked\""),
        ));
        assert_eq!(run(&mut e, &[write(S, 1, r"c:\x\a.LOCKED")]).len(), 1);
        assert!(run(&mut e, &[write(S, 1, r"c:\x\a.txt")]).is_empty());

        let toml = rule(
            "B-3",
            "logic = \"at_least\"\ncount = 3\nwindow_secs = 10\ngroup_by = \"extension\"",
            &cond("w", "file_write", "match.path = { glob = 'c:\\data\\*' }"),
        );
        let mut e = engine(&toml);
        let mixed = [
            write(S, 1, r"C:\data\1.a"),
            write(S, 1, r"C:\data\2.b"),
            write(S, 1, r"C:\data\3.a"),
            write(S, 1, r"C:\other\4.a"),
        ];
        assert!(run(&mut e, &mixed).is_empty());
        let a = run(&mut e, &[write(2 * S, 1, r"C:\data\5.a")]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].matched.len(), 3);
        // State is reset after an alert.
        assert!(run(&mut e, &[write(3 * S, 1, r"C:\data\6.a")]).is_empty());
    }

    #[test]
    fn at_least_distinct_counts_different_values_only() {
        use std::net::SocketAddr;
        let toml = rule(
            "B-4",
            "logic = \"at_least\"\ncount = 3\nwindow_secs = 10\ndistinct = \"remote_ip\"",
            &cond("c", "network_connect", "match.remote_port = \"445\""),
        );
        let conn = |t: u64, ip: &str| {
            ev(
                t,
                k(1),
                EventKind::NetworkConnect {
                    transport: crate::event::Transport::Tcp,
                    local: "10.0.0.1:50000".parse::<SocketAddr>().unwrap(),
                    remote: format!("{ip}:445").parse::<SocketAddr>().unwrap(),
                },
            )
        };
        let mut e = engine(&toml);
        // Ten connections to one host: never three distinct hosts.
        let same: Vec<Event> = (0..10).map(|i| conn(S + i, "10.0.0.9")).collect();
        assert!(run(&mut e, &same).is_empty());
        assert!(run(&mut e, &[conn(2 * S, "10.0.0.8")]).is_empty());
        let a = run(&mut e, &[conn(3 * S, "10.0.0.7")]);
        assert_eq!(a.len(), 1, "three distinct hosts");
        // Distinct values outside the window do not count.
        let mut e = engine(&toml);
        assert!(
            run(
                &mut e,
                &[
                    conn(S, "10.0.0.1"),
                    conn(2 * S, "10.0.0.2"),
                    conn(20 * S, "10.0.0.3")
                ]
            )
            .is_empty()
        );
    }

    #[test]
    fn scopes_child_parent_ancestor_descendant() {
        let tree = [
            start(S, 1, 0, r"c:\office\winword.exe"),
            start(2 * S, 2, 1, r"c:\w\cmd.exe"),
            start(3 * S, 3, 2, r"c:\w\powershell.exe"),
        ];
        // child: the subject started a child with that image.
        let mut e = engine(&rule(
            "B-4",
            "",
            &cond(
                "c",
                "process_start",
                "scope = \"child\"\nmatch.image_name = \"cmd.exe\"",
            ),
        ));
        let a = run(&mut e, &tree);
        assert_eq!(a.iter().map(|x| x.subject).collect::<Vec<_>>(), vec![k(1)]);
        // descendant: every ancestor of the acting process is a subject.
        let mut e = engine(&rule(
            "B-5",
            "",
            &cond("d", "file_write", "scope = \"descendant\""),
        ));
        run(&mut e, &tree);
        let a = run(&mut e, &[write(4 * S, 3, "x")]);
        let subjects: Vec<_> = a.iter().map(|x| x.subject).collect();
        assert_eq!(subjects, vec![k(1), k(2)]);
        // parent / ancestor: the acting process's children / descendants are subjects.
        let mut e = engine(&rule(
            "B-6",
            "",
            &cond("p", "file_write", "scope = \"parent\""),
        ));
        run(&mut e, &tree);
        let a = run(&mut e, &[write(4 * S, 1, "x")]);
        assert_eq!(a.iter().map(|x| x.subject).collect::<Vec<_>>(), vec![k(2)]);
        let mut e = engine(&rule(
            "B-7",
            "",
            &cond("a", "file_write", "scope = \"ancestor\""),
        ));
        run(&mut e, &tree);
        let a = run(&mut e, &[write(4 * S, 1, "x")]);
        assert_eq!(
            a.iter().map(|x| x.subject).collect::<Vec<_>>(),
            vec![k(2), k(3)]
        );
        // process / parent attribute matchers come from the tree.
        let mut e = engine(&rule(
            "B-8",
            "",
            &cond(
                "pa",
                "file_write",
                "process.image_name = \"powershell.exe\"\nparent.image_name = \"cmd.exe\"",
            ),
        ));
        run(&mut e, &tree);
        assert_eq!(run(&mut e, &[write(4 * S, 3, "x")]).len(), 1);
        assert!(run(&mut e, &[write(4 * S, 2, "x")]).is_empty());
        // Unknown (placeholder) processes have no attributes: no match.
        assert!(run(&mut e, &[write(4 * S, 99, "x")]).is_empty());
    }

    #[test]
    fn partial_state_is_bounded_and_evictions_counted() {
        let cfg = EngineConfig {
            max_partials_per_rule: 2,
            ..EngineConfig::default()
        };
        let mut e = engine_with(&ab_rule("all"), cfg);
        run(
            &mut e,
            &[
                write(S, 1, "a.txt"),
                write(S, 2, "a.txt"),
                write(S, 3, "a.txt"),
            ],
        );
        assert_eq!(e.metrics().partial_evictions, 1);
        // Process 1's partial match (the oldest) was evicted, never silently.
        assert!(run(&mut e, &[write(2 * S, 1, "b.txt")]).is_empty());
        assert_eq!(run(&mut e, &[write(2 * S, 3, "b.txt")]).len(), 1);
    }

    #[test]
    fn scoring_window_cap_allow_list_and_verdict() {
        let toml = rule("B-10", "", &cond("x", "file_write", "match.file_name = \"x\""))
            + &rule("B-11", "", &cond("y", "file_write", "match.file_name = \"y\""))
                .replace("score = 60", "score = 60\n[[rule.allow]]\nimage_name = \"backup.exe\"\nscore = 5\nreason = \"backup agent\"");
        let mut e = engine(&toml);
        run(&mut e, &[start(S, 1, 0, r"c:\a\tool.exe")]);
        // The same rule repeated counts once (per-rule cap).
        let a = run(&mut e, &[write(2 * S, 1, "x"), write(3 * S, 1, "x")]);
        assert_eq!(a.len(), 2);
        assert_eq!(
            (a[1].decision.verdict, a[1].decision.score),
            (Verdict::Suspicious, 60)
        );
        // A second rule on the same process: 120 → Malicious.
        let a = run(&mut e, &[write(4 * S, 1, "y")]);
        assert_eq!(
            (a[0].decision.verdict, a[0].decision.score),
            (Verdict::Malicious, 120)
        );
        // Outside the score window the old hits no longer count.
        let late = 4 * S + 601 * S;
        let a = run(&mut e, &[write(late, 1, "y")]);
        assert_eq!(a[0].decision.score, 60);
        // The allow-list lowers B-11's score for backup.exe but the rule still fires.
        run(&mut e, &[start(late, 2, 0, r"c:\b\BACKUP.EXE")]);
        let a = run(&mut e, &[write(late, 2, "y")]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].signal.score, 5);
        assert_eq!(a[0].score_reduced.as_deref(), Some("backup agent"));
        assert_eq!(a[0].decision.verdict, Verdict::Clean);
        assert_eq!(e.metrics().alerts, 5);
    }

    #[test]
    fn lost_out_of_order_and_metrics_are_counted() {
        let mut e = engine(&ab_rule("all"));
        run(
            &mut e,
            &[start(5 * S, 1, 0, "a.exe"), start(6 * S, 2, 0, "b.exe")],
        );
        let lost = |p| {
            ev(
                7 * S,
                p,
                EventKind::Lost {
                    count: 3,
                    reason: "overrun".into(),
                },
            )
        };
        run(&mut e, &[lost(k(1)), write(S, 1, "a.txt")]);
        let m = e.metrics();
        assert_eq!((m.lost_notices, m.lost_events, m.out_of_order), (1, 3, 1));
        // Parent k(0) is `ProcessKey::NONE`, so no placeholder: only process 1 is incomplete.
        assert_eq!(m.incomplete_processes, 1);
        run(&mut e, &[lost(ProcessKey::NONE)]);
        let m = e.metrics();
        assert_eq!(
            (m.lost_notices, m.lost_events, m.incomplete_processes),
            (2, 6, 2)
        );
        assert_eq!(m.events, 5);
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("\"partial_evictions\":0"), "{json}");
    }

    #[test]
    fn matched_events_are_bounded_and_strings_printable() {
        let toml = rule(
            "B-12",
            "logic = \"at_least\"\ncount = 10\nwindow_secs = 10",
            &cond("w", "file_write", ""),
        );
        let cfg = EngineConfig {
            max_matched_events: 4,
            ..EngineConfig::default()
        };
        let mut e = engine_with(&toml, cfg);
        let events: Vec<_> = (0..10)
            .map(|i| write(S, 1, &format!("f{i}\u{1b}[31m")))
            .collect();
        let a = run(&mut e, &events);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].matched.len(), 4);
        assert!(a[0].matched_truncated);
        assert!(!a[0].matched[0].summary.contains('\u{1b}'));
        assert_eq!(e.metrics().matched_truncated, 1);
    }

    #[test]
    fn invalid_policy_is_rejected() {
        let cfg = EngineConfig {
            policy: Policy {
                suspicious_threshold: 0,
                ..Policy::default()
            },
            ..EngineConfig::default()
        };
        let rules = RuleSet::default();
        assert!(Engine::new(rules, cfg, DeviceMap::new()).is_err());
    }

    /// T-72: parent-PID spoofing. `cmd.exe` reports explorer.exe as its parent, but winword.exe
    /// really created it; B-0001 (`parent.image_name` = Office) must still fire.
    #[test]
    fn parent_conditions_also_match_the_real_creator() {
        let mut e = Engine::new(
            crate::builtin::builtin_rules().unwrap(),
            EngineConfig::default(),
            DeviceMap::new(),
        )
        .unwrap();
        let spoofed = |creator: Option<ProcessKey>| {
            ev(
                3 * S,
                k(30),
                EventKind::ProcessStart {
                    parent: k(10),
                    image: r"C:\Windows\System32\cmd.exe".into(),
                    command_line: "cmd.exe /c whoami".into(),
                    command_line_truncated: false,
                    integrity: None,
                    session_id: None,
                    user_sid: None,
                    creator,
                },
            )
        };
        let base = [
            start(S, 10, 1, r"C:\Windows\explorer.exe"),
            start(
                2 * S,
                20,
                10,
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            ),
        ];
        // Without the creator, the spoofed parent hides the Office origin (the known gap).
        let mut alerts = run(&mut e, &base);
        alerts.extend(run(&mut e, &[spoofed(None)]));
        assert!(
            alerts.iter().all(|a| a.rule_id != "B-0001"),
            "explorer.exe parent alone must not fire B-0001: {alerts:?}"
        );
        // With the real creator known, B-0001 fires for cmd.exe.
        let mut e2 = Engine::new(
            crate::builtin::builtin_rules().unwrap(),
            EngineConfig::default(),
            DeviceMap::new(),
        )
        .unwrap();
        let mut alerts = run(&mut e2, &base);
        alerts.extend(run(&mut e2, &[spoofed(Some(k(20)))]));
        let hit: Vec<&Alert> = alerts.iter().filter(|a| a.rule_id == "B-0001").collect();
        assert_eq!(hit.len(), 1, "{alerts:?}");
        assert_eq!(hit.first().map(|a| a.subject), Some(k(30)));
        assert!(
            hit.first()
                .and_then(|a| a.subject_image.as_deref())
                .is_some_and(|i| i.ends_with("cmd.exe")),
            "{hit:?}"
        );
    }
}
