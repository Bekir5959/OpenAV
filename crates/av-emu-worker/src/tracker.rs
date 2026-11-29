// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Emulator-independent bookkeeping of one emulation: which bytes the sample wrote, which pages
//! it executed, the facts collected so far and the budgets that ran out.
//!
//! Everything here is bounded: the written-byte set holds at most [`MAX_INTERVALS`] intervals
//! (beyond that a new write is merged into its nearest neighbour — an over-approximation that
//! keeps memory bounded and can only make a region larger, never hide a write), the executed
//! page set grows with the emulated code the sample really ran (itself bounded by the
//! instruction and memory budgets), and the facts are capped by the protocol's
//! [`av_emu_proto::MAX_EVENTS`], trace and dump limits.

use std::collections::{BTreeMap, HashSet};

use av_emu_proto::{ApiCall, Budget, Event, MAX_EVENTS, MAX_NAME, clip};

/// Most distinct written intervals tracked.
pub const MAX_INTERVALS: usize = 65_536;

/// Page size used for the executed-page set (self-modification is reported per page).
pub const PAGE: u64 = 0x1000;

/// Event slots kept free for the final budget events (one per [`Budget`] kind).
const RESERVED_EVENTS: usize = Budget::ALL.len();

/// A set of written byte ranges `[start, end)`, merged when they touch or overlap.
#[derive(Debug, Default)]
pub struct Written {
    /// start → end (exclusive).
    ranges: BTreeMap<u64, u64>,
}

impl Written {
    /// Records a write of `len` bytes at `addr` (`len` 0 is ignored).
    pub fn insert(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut start = addr;
        let mut end = addr.saturating_add(len);
        // Merge with every range that touches [start, end].
        while let Some((&s, &e)) = self.ranges.range(..=end).next_back() {
            if e < start {
                break;
            }
            self.ranges.remove(&s);
            start = start.min(s);
            end = end.max(e);
        }
        if self.ranges.len() >= MAX_INTERVALS {
            // Bounded memory: extend the nearest preceding range (or the first one) instead.
            let neighbour = self
                .ranges
                .range(..start)
                .next_back()
                .map(|(&s, &e)| (s, e))
                .or_else(|| self.ranges.iter().next().map(|(&s, &e)| (s, e)));
            if let Some((s, e)) = neighbour {
                self.ranges.remove(&s);
                start = start.min(s);
                end = end.max(e);
                // The widened range may now swallow later ranges.
                while let Some((&s2, &e2)) = self.ranges.range(start..=end).next() {
                    self.ranges.remove(&s2);
                    end = end.max(e2);
                }
            }
        }
        self.ranges.insert(start, end);
    }

    /// The written range that contains `addr`, if any.
    #[must_use]
    pub fn containing(&self, addr: u64) -> Option<(u64, u64)> {
        let (&s, &e) = self.ranges.range(..=addr).next_back()?;
        (addr < e).then_some((s, e))
    }

    /// Whether nothing was written yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Number of tracked ranges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }
}

/// A dump taken during the emulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dump {
    /// Emulated address of the first byte.
    pub address: u64,
    /// The bytes (1..=the remaining dump budget).
    pub data: Vec<u8>,
}

/// Facts and budgets of one emulation (filled by the emulator's hooks).
#[derive(Debug)]
pub struct Collector {
    /// Bytes the sample wrote.
    pub written: Written,
    /// Pages the sample executed.
    executed: HashSet<u64>,
    /// Last executed page (avoids a hash lookup per instruction).
    last_page: Option<u64>,
    /// Written ranges already reported as write → execute: start → end.
    reported_wx: BTreeMap<u64, u64>,
    /// Pages already reported as self-modified.
    reported_smc: HashSet<u64>,
    events: Vec<Event>,
    events_overflow: bool,
    budgets: Vec<Budget>,
    trace: Vec<ApiCall>,
    max_trace: usize,
    dumps: Vec<Dump>,
    max_dumps: usize,
    dump_bytes_left: u64,
    max_dump: u64,
}

impl Collector {
    /// A collector for the given trace and dump limits (`max_dump` caps one dump).
    #[must_use]
    pub fn new(max_trace: u32, max_dumps: u32, max_dump_bytes: u64, max_dump: u64) -> Self {
        Self {
            written: Written::default(),
            executed: HashSet::new(),
            last_page: None,
            reported_wx: BTreeMap::new(),
            reported_smc: HashSet::new(),
            events: Vec::new(),
            events_overflow: false,
            budgets: Vec::new(),
            trace: Vec::new(),
            max_trace: usize::try_from(max_trace).unwrap_or(usize::MAX),
            dumps: Vec::new(),
            max_dumps: usize::try_from(max_dumps).unwrap_or(usize::MAX),
            dump_bytes_left: max_dump_bytes,
            max_dump,
        }
    }

    /// Records a fact. Beyond the protocol's event cap the fact is dropped and
    /// [`Budget::Events`] is reported at the end (never silently).
    pub fn fact(&mut self, event: Event) {
        let cap = usize::try_from(MAX_EVENTS)
            .unwrap_or(usize::MAX)
            .saturating_sub(RESERVED_EVENTS);
        if self.events.len() < cap {
            if !self.events.contains(&event) || matches!(event, Event::Exception { .. }) {
                self.events.push(event);
            }
        } else {
            self.events_overflow = true;
        }
    }

    /// Records that a budget ran out (reported once, at the end).
    pub fn budget(&mut self, budget: Budget) {
        if !self.budgets.contains(&budget) {
            self.budgets.push(budget);
        }
    }

    /// Whether a budget was reported.
    #[must_use]
    pub fn budget_hit(&self, budget: Budget) -> bool {
        self.budgets.contains(&budget)
    }

    /// A CPU write of `len` bytes at `addr`: tracked, and reported as self-modification when it
    /// lands on a page the sample already executed (once per page).
    pub fn on_write(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.written.insert(addr, len);
        let first = addr / PAGE;
        let last = addr.saturating_add(len.saturating_sub(1)) / PAGE;
        for page in first..=last {
            if self.executed.contains(&page) && self.reported_smc.insert(page) {
                self.fact(Event::SelfModification {
                    address: addr,
                    size: len,
                });
                break;
            }
        }
    }

    /// An instruction about to execute at `pc`. Returns the written range to dump when this is
    /// the first execution inside it (a write → execute fact has then been recorded).
    pub fn on_execute(&mut self, pc: u64) -> Option<(u64, u64)> {
        let page = pc / PAGE;
        if self.last_page != Some(page) {
            self.executed.insert(page);
            self.last_page = Some(page);
        }
        if self.written.is_empty() {
            return None;
        }
        let (start, end) = self.written.containing(pc)?;
        if self.wx_reported(start, end) {
            return None;
        }
        self.reported_wx.insert(start, end);
        self.fact(Event::WriteExecute {
            address: pc,
            size: end.saturating_sub(start),
        });
        Some((start, end))
    }

    /// Whether a reported write → execute range overlaps `[start, end)`.
    fn wx_reported(&self, start: u64, end: u64) -> bool {
        if let Some((_, &e)) = self.reported_wx.range(..=start).next_back()
            && e > start
        {
            return true;
        }
        self.reported_wx.range(start..end).next().is_some()
    }

    /// How many bytes a dump of `want` bytes may have now (0: none), recording the budgets that
    /// cut it.
    pub fn dump_allowance(&mut self, want: u64) -> u64 {
        if self.dumps.len() >= self.max_dumps {
            self.budget(Budget::Dumps);
            return 0;
        }
        let allowed = want.min(self.max_dump).min(self.dump_bytes_left);
        if allowed < want {
            self.budget(Budget::DumpBytes);
        }
        allowed
    }

    /// Stores a dump taken within [`Collector::dump_allowance`].
    pub fn dump(&mut self, address: u64, data: Vec<u8>) {
        if data.is_empty() || self.dumps.len() >= self.max_dumps {
            return;
        }
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if len > self.dump_bytes_left || len > self.max_dump {
            self.budget(Budget::DumpBytes);
            return;
        }
        self.dump_bytes_left = self.dump_bytes_left.saturating_sub(len);
        self.dumps.push(Dump { address, data });
    }

    /// One API trace entry; beyond the trace limit [`Budget::Trace`] is reported.
    pub fn api_call(&mut self, caller: u64, name: &str) {
        if self.trace.len() >= self.max_trace {
            self.budget(Budget::Trace);
            return;
        }
        let name = clip(name, MAX_NAME);
        if name.is_empty() {
            return;
        }
        self.trace.push(ApiCall {
            caller,
            name: name.to_owned(),
        });
    }

    /// The collected facts: events (facts first, then the budget events, [`Budget::Events`]
    /// last), trace and dumps.
    #[must_use]
    pub fn finish(mut self) -> (Vec<Event>, Vec<ApiCall>, Vec<Dump>) {
        for budget in std::mem::take(&mut self.budgets) {
            if budget != Budget::Events {
                self.events.push(Event::BudgetExhausted(budget));
            }
        }
        if self.events_overflow {
            self.events.push(Event::BudgetExhausted(Budget::Events));
        }
        (self.events, self.trace, self.dumps)
    }

    /// The facts recorded so far (for the final status).
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }
}
