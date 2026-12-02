// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The service's components (Phase 9.5 WP 1): each one has a state (starting, running,
//! degraded with a reason, disabled), its own progress counter and, if it is supervised for
//! stalls, a limit on the time between two progress reports. The heartbeat advances only while
//! every supervised component makes progress, so the watchdog restarts a service with a hung
//! component instead of a service that silently stopped protecting. A component run through
//! [`crate::ServiceCore::supervise`] is restarted after an error or a panic, with a doubling,
//! capped back-off.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use av_ipc::message::ComponentStatus;

/// State of a component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Started, not yet doing its job (e.g. sensors not armed).
    Starting,
    /// Doing its job.
    Running,
    /// Running with a problem (stalled, restarting, not armed in time).
    Degraded(String),
    /// Not running on purpose (configuration, shutdown); not supervised.
    Disabled(String),
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Degraded(_) => "degraded",
            Self::Disabled(_) => "disabled",
        }
    }

    fn reason(&self) -> Option<String> {
        match self {
            Self::Degraded(r) | Self::Disabled(r) => Some(r.clone()),
            Self::Starting | Self::Running => None,
        }
    }
}

#[derive(Debug)]
struct Slot {
    name: String,
    state: State,
    progress: u64,
    last_progress: Instant,
    stall_limit: Option<Duration>,
    restarts: u64,
    /// Degraded by a stall (cleared, and the state restored, by the next progress).
    stalled: Option<State>,
}

/// The components of one service.
#[derive(Debug, Default)]
pub struct Registry {
    slots: Mutex<Vec<Slot>>,
}

/// A stall found by [`Registry::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stall {
    /// The component.
    pub name: String,
    /// Time since its last progress.
    pub since: Duration,
}

/// The result of [`Registry::check`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckResult {
    /// Components that stalled since the last check.
    pub new_stalls: Vec<Stall>,
    /// Every supervised component made progress within its limit.
    pub all_progressing: bool,
}

fn lock(m: &Mutex<Vec<Slot>>) -> std::sync::MutexGuard<'_, Vec<Slot>> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Registry {
    /// Registers `name` (state `Starting`), or returns the existing component of that name
    /// (back to `Starting`, progress clock reset). `stall_limit`: the longest time between two
    /// progress reports before the component counts as stalled (`None`: not supervised).
    pub fn register(self: &Arc<Self>, name: &str, stall_limit: Option<Duration>) -> Component {
        let mut slots = lock(&self.slots);
        let index = match slots.iter().position(|s| s.name == name) {
            Some(i) => {
                if let Some(s) = slots.get_mut(i) {
                    s.state = State::Starting;
                    s.last_progress = Instant::now();
                    s.stall_limit = stall_limit;
                    s.stalled = None;
                }
                i
            }
            None => {
                slots.push(Slot {
                    name: name.to_owned(),
                    state: State::Starting,
                    progress: 0,
                    last_progress: Instant::now(),
                    stall_limit,
                    restarts: 0,
                    stalled: None,
                });
                slots.len().saturating_sub(1)
            }
        };
        Component {
            registry: Arc::clone(self),
            index,
        }
    }

    /// Marks components that have not made progress within their limit as degraded (once per
    /// stall) and says whether every supervised component is progressing. Disabled components
    /// and components without a limit are not supervised.
    pub fn check(&self, now: Instant) -> CheckResult {
        let mut out = CheckResult {
            all_progressing: true,
            ..CheckResult::default()
        };
        for s in lock(&self.slots).iter_mut() {
            let Some(limit) = s.stall_limit else { continue };
            if matches!(s.state, State::Disabled(_)) {
                continue;
            }
            let since = now.saturating_duration_since(s.last_progress);
            if since <= limit {
                continue;
            }
            out.all_progressing = false;
            if s.stalled.is_none() {
                let reason = format!("no progress for {} s", since.as_secs());
                s.stalled = Some(std::mem::replace(&mut s.state, State::Degraded(reason)));
                out.new_stalls.push(Stall {
                    name: s.name.clone(),
                    since,
                });
            }
        }
        out
    }

    /// Every component, for the status verb.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ComponentStatus> {
        lock(&self.slots)
            .iter()
            .map(|s| ComponentStatus {
                name: s.name.clone(),
                state: s.state.name().to_owned(),
                reason: s.state.reason(),
                progress: s.progress,
                restarts: s.restarts,
            })
            .collect()
    }

    fn with(&self, index: usize, f: impl FnOnce(&mut Slot)) {
        if let Some(s) = lock(&self.slots).get_mut(index) {
            f(s);
        }
    }
}

/// A handle of one registered component (cheap to clone).
#[derive(Debug, Clone)]
pub struct Component {
    registry: Arc<Registry>,
    index: usize,
}

impl Component {
    /// Reports progress; a component degraded by a stall gets its earlier state back.
    pub fn progress(&self) {
        self.registry.with(self.index, |s| {
            s.progress = s.progress.saturating_add(1);
            s.last_progress = Instant::now();
            if let Some(previous) = s.stalled.take() {
                s.state = previous;
            }
        });
    }

    /// Sets the state (a stall in progress is replaced by it).
    pub fn set(&self, state: State) {
        self.registry.with(self.index, |s| {
            s.stalled = None;
            s.last_progress = Instant::now();
            s.state = state;
        });
    }

    /// Counts a restart after a failure.
    pub fn restarted(&self) {
        self.registry.with(self.index, |s| {
            s.restarts = s.restarts.saturating_add(1);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_of(r: &Registry, name: &str) -> ComponentStatus {
        r.snapshot().into_iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn a_stalled_component_is_degraded_until_it_progresses() {
        let r = Arc::new(Registry::default());
        let a = r.register("a", Some(Duration::from_secs(10)));
        let _free = r.register("free", None);
        a.set(State::Running);
        let t0 = Instant::now();
        assert!(r.check(t0).all_progressing);
        let late = t0 + Duration::from_secs(11);
        let c = r.check(late);
        assert!(!c.all_progressing);
        assert_eq!(c.new_stalls.len(), 1);
        assert_eq!(c.new_stalls[0].name, "a");
        assert_eq!(state_of(&r, "a").state, "degraded");
        // Reported once per stall, still blocking.
        let c = r.check(late);
        assert!(c.new_stalls.is_empty() && !c.all_progressing);
        a.progress();
        assert!(r.check(Instant::now()).all_progressing);
        let s = state_of(&r, "a");
        assert_eq!((s.state.as_str(), s.progress), ("running", 1));
        // Disabled components are not supervised.
        a.set(State::Disabled("off".into()));
        assert!(r.check(late + Duration::from_secs(60)).all_progressing);
        assert_eq!(state_of(&r, "a").reason.as_deref(), Some("off"));
    }

    #[test]
    fn registering_again_keeps_the_counters() {
        let r = Arc::new(Registry::default());
        let a = r.register("a", None);
        a.progress();
        a.restarted();
        let again = r.register("a", None);
        let s = state_of(&r, "a");
        assert_eq!(
            (s.state.as_str(), s.progress, s.restarts),
            ("starting", 1, 1)
        );
        again.set(State::Running);
        assert_eq!(r.snapshot().len(), 1);
    }
}
