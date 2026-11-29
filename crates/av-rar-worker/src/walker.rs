// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The state of one walk on the worker side: the budget, and the [`Channel`] through which
//! entries and events leave the worker as protocol frames. The UnRAR wrapper (`rar.rs`) reports
//! everything through this type and never writes frames itself.

use std::io;

use av_rar_proto::{
    Done, DoneStatus, Entry, EntryEnd, Event, EventKind, FromWorker, Limit, MAX_DATA, MAX_DETAIL,
    MAX_NAME, Next, clip,
};

use crate::budget::Budget;

/// Where the frames of a walk go, and where the client's answers come from.
///
/// The program implements it over its stdin/stdout ([`crate::serve`]); tests and the fuzz target
/// implement it in memory.
pub trait Channel {
    /// Sends one frame (it may be buffered until [`Channel::next`]).
    ///
    /// # Errors
    /// When the client can no longer be reached; the walk then ends.
    fn send(&mut self, frame: &FromWorker) -> io::Result<()>;

    /// Flushes and waits for the client's answer to a delivered entry.
    ///
    /// # Errors
    /// When the client is gone or answers with anything but `Next`; the walk then ends.
    fn next(&mut self) -> io::Result<Next>;
}

/// What the walk does after a delivered entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    /// Go on with the next entry.
    Continue,
    /// The client's consumer stopped: report whether entries remained, then end.
    Stop,
    /// End the walk now.
    Halt,
}

/// Shared state of one walk.
pub(crate) struct Walker<'c> {
    pub(crate) budget: Budget,
    container_len: u64,
    /// Largest dictionary accepted, in KiB.
    pub(crate) max_dict_kb: u32,
    channel: &'c mut dyn Channel,
    next_index: u64,
    incomplete: bool,
    unscanned: bool,
    entries_remained: bool,
    pub(crate) reopens: u32,
    pub(crate) lock_wait_ms: u64,
    /// The first channel failure; afterwards nothing is sent and the walk winds down.
    failure: Option<io::Error>,
}

impl<'c> Walker<'c> {
    pub(crate) fn new(
        budget: Budget,
        container_len: u64,
        max_dict_kb: u32,
        channel: &'c mut dyn Channel,
    ) -> Self {
        Self {
            budget,
            container_len,
            max_dict_kb: max_dict_kb.min(av_rar_proto::MAX_DICT_KB),
            channel,
            next_index: 0,
            incomplete: false,
            unscanned: false,
            entries_remained: false,
            reopens: 0,
            lock_wait_ms: 0,
            failure: None,
        }
    }

    fn send(&mut self, frame: &FromWorker) {
        if self.failure.is_some() {
            return;
        }
        if let Err(e) = self.channel.send(frame) {
            self.failure = Some(e);
        }
    }

    /// The channel failed: the client is gone.
    pub(crate) fn failed(&self) -> bool {
        self.failure.is_some()
    }

    /// Ends the walk: the summary for `Done`, or the channel failure.
    pub(crate) fn finish(self) -> Result<Done, io::Error> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        let status = if self.unscanned {
            DoneStatus::Unscanned
        } else if self.incomplete {
            DoneStatus::Partial
        } else {
            DoneStatus::Complete
        };
        Ok(Done {
            status,
            entries_remained: self.entries_remained,
            reopens: self.reopens,
            lock_wait_ms: self.lock_wait_ms,
        })
    }

    fn event(&mut self, kind: EventKind, detail: &str) {
        let detail = clip(detail, MAX_DETAIL).to_owned();
        self.send(&FromWorker::Event(Event { kind, detail }));
    }

    /// Nothing of the container could be read.
    pub(crate) fn unscanned(&mut self, reason: String) {
        self.unscanned = true;
        self.incomplete = true;
        self.event(EventKind::Unscanned, &reason);
    }

    /// Part of the container was not read.
    pub(crate) fn partial(&mut self, reason: String) {
        self.incomplete = true;
        self.event(EventKind::Incomplete, &reason);
    }

    /// A worker-side limit was hit.
    pub(crate) fn limit(&mut self, hit: Limit) {
        self.incomplete = true;
        self.event(EventKind::Limit(hit), "");
    }

    /// Password-protected content.
    pub(crate) fn encrypted(&mut self, what: &str) {
        self.incomplete = true;
        self.event(EventKind::Encrypted, what);
    }

    /// Damaged headers or data.
    pub(crate) fn malformed(&mut self, detail: String) {
        self.incomplete = true;
        self.event(EventKind::Malformed, &detail);
    }

    /// A method or feature that is not decoded.
    pub(crate) fn unsupported(&mut self, detail: &str) {
        self.incomplete = true;
        self.event(EventKind::Unsupported, detail);
    }

    /// Counts and announces one entry. Returns `false` when the walk must stop (entry count,
    /// deadline, or the client is gone).
    pub(crate) fn begin_entry(&mut self, header: &EntryInfo<'_>) -> bool {
        if self.failed() {
            return false;
        }
        if let Err(hit) = self.budget.charge_entry() {
            self.limit(hit);
            return false;
        }
        let entry = Entry {
            index: self.next_index,
            name: clip(header.name, MAX_NAME).as_bytes().to_vec(),
            is_dir: header.is_dir,
            encrypted: header.encrypted,
            split_before: header.split_before,
            split_after: header.split_after,
            compressed_size: Some(header.pack_size),
        };
        self.next_index = self.next_index.saturating_add(1);
        self.send(&FromWorker::Entry(entry));
        !self.failed()
    }

    /// The announced entry ends without content.
    pub(crate) fn skipped(&mut self) {
        self.send(&FromWorker::EntryEnd(EntryEnd::Skipped));
    }

    /// The compressed size the ratio check should use: the entry's own compressed size when it
    /// is known and plausible, otherwise the container length (never an over-estimate of the
    /// ratio). `None` only for an empty container.
    pub(crate) fn ratio_base(&self, compressed: Option<u64>) -> Option<u64> {
        if self.container_len == 0 {
            return None;
        }
        Some(
            compressed
                .unwrap_or(self.container_len)
                .min(self.container_len),
        )
    }

    /// Hands the (bounded) content of the announced entry to the client and returns its answer.
    pub(crate) fn deliver(
        &mut self,
        declared_size: Option<u64>,
        data: &[u8],
        hit: Option<Limit>,
        error: Option<String>,
    ) -> Flow {
        for chunk in data.chunks(MAX_DATA) {
            self.send(&FromWorker::Data(chunk.to_vec()));
        }
        let error = error.map(|text| clip(&text, MAX_DETAIL).to_owned());
        self.send(&FromWorker::EntryEnd(EntryEnd::Delivered {
            declared_size,
            hit,
            error,
        }));
        if self.failed() {
            return Flow::Halt;
        }
        match self.channel.next() {
            Ok(Next::Continue) => Flow::Continue,
            Ok(Next::Stop) => Flow::Stop,
            Ok(Next::Halt) => Flow::Halt,
            Err(e) => {
                self.failure = Some(e);
                Flow::Halt
            }
        }
    }

    /// The client's consumer stopped the walk; `remaining` tells whether unvisited entries were
    /// left.
    pub(crate) fn stopped_by_sink(&mut self, remaining: bool) {
        self.entries_remained = remaining;
    }
}

/// What [`Walker::begin_entry`] announces about an entry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EntryInfo<'a> {
    pub(crate) name: &'a str,
    pub(crate) is_dir: bool,
    pub(crate) encrypted: bool,
    pub(crate) split_before: bool,
    pub(crate) split_after: bool,
    pub(crate) pack_size: u64,
}
