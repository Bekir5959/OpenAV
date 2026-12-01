// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! A scripted stand-in for the driver's port, so the client and the dispatcher run (and are
//! tested) on every platform without loading a driver.
//!
//! The mock behaves like the driver's `FltSendMessage` with a timeout: every request waits only
//! [`MockPort::set_driver_timeout`] (default [`DRIVER_REPLY_TIMEOUT_MS`]); a reply after that
//! fails with [`PortError::NoWaiter`] and is recorded as late, as the real port answers
//! `ERROR_FLT_NO_WAITER_FOR_REPLY`. Replies are decoded with the driver's own entry point
//! (`decode_exec_verdict`, after stripping the Filter Manager header) and control messages
//! with `decode_control`; controls are answered by a handler (default: accept), and a
//! `QueryStats` makes the mock send the configured `Stats` message as the driver does: from
//! inside the control call, which returns only when a `get_message` has picked the message up
//! and fails with [`STATS_NOT_PICKED_UP`] when none does within
//! [`MockPort::set_stats_pickup_timeout`] (default [`DRIVER_STATS_PICKUP_MS`]).

use std::collections::{HashMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use av_driver_proto::fltmgr::{FLT_HEADER_LEN, MessageHeader, ReplyHeader};
use av_driver_proto::{
    Control, DRIVER_REPLY_TIMEOUT_MS, EXEC_VERDICT_LEN, ExecRequest, ExecVerdict, Message, Stats,
    decode_control, decode_exec_verdict,
};

use crate::port::{Port, PortError};

/// How long the driver's message callback waits for a `Stats` message to be picked up
/// (`STATS_SEND_TIMEOUT_MS` in `driver/av-driver/src/port.rs`), in milliseconds.
pub const DRIVER_STATS_PICKUP_MS: u64 = 1_000;

/// What `FilterSendMessage` reports when the driver's `Stats` message was not picked up in
/// time: the driver returns `STATUS_IO_TIMEOUT`, which arrives as
/// `HRESULT_FROM_WIN32(ERROR_SEM_TIMEOUT)`, `0x80070079` (seen on the Windows CI runner).
pub const STATS_NOT_PICKED_UP: PortError = PortError::Os(0x8007_0079_u32.cast_signed());

/// `now + wait`, capped at a day from now (the mock never waits that long).
fn after(wait: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(wait.min(Duration::from_secs(86_400)))
        .unwrap_or(now)
}

/// A control handler: gets the decoded control message, returns the call's result.
pub type ControlHandler = Box<dyn Fn(&Control) -> Result<(), PortError> + Send + Sync>;

/// One reply the mock received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockReply {
    /// Filter Manager message ID it answered.
    pub message_id: u64,
    /// The decoded verdict.
    pub verdict: ExecVerdict,
    /// When it arrived.
    pub at: Instant,
    /// Whether the (mock) driver was still waiting for it.
    pub in_time: bool,
}

#[derive(Default)]
struct State {
    /// Queued messages with their Filter Manager message ID (0 for raw bytes).
    inbox: VecDeque<(u64, Vec<u8>)>,
    waiting: HashMap<u64, Instant>,
    replies: Vec<MockReply>,
    bad_replies: usize,
    controls: Vec<Control>,
    bad_controls: usize,
    next_id: u64,
    disconnected: bool,
    timeout: Duration,
    stats_pickup: Duration,
    stats: Option<Stats>,
}

/// The scripted port.
pub struct MockPort {
    state: Mutex<State>,
    changed: Condvar,
    handler: Mutex<Option<ControlHandler>>,
}

impl std::fmt::Debug for MockPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockPort").finish_non_exhaustive()
    }
}

impl Default for MockPort {
    fn default() -> Self {
        Self::new()
    }
}

impl MockPort {
    /// An empty, connected port that accepts every control message and has no statistics to
    /// send.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                next_id: 1,
                timeout: Duration::from_millis(u64::from(DRIVER_REPLY_TIMEOUT_MS)),
                stats_pickup: Duration::from_millis(DRIVER_STATS_PICKUP_MS),
                ..State::default()
            }),
            changed: Condvar::new(),
            handler: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers control messages with `handler` instead of accepting them.
    pub fn set_control_handler(&self, handler: ControlHandler) {
        *self.handler.lock().unwrap_or_else(PoisonError::into_inner) = Some(handler);
    }

    /// How long the (mock) driver waits for each reply.
    pub fn set_driver_timeout(&self, timeout: Duration) {
        self.lock().timeout = timeout;
    }

    /// How long a `QueryStats` call waits for a `get_message` to pick its `Stats` message up.
    pub fn set_stats_pickup_timeout(&self, timeout: Duration) {
        self.lock().stats_pickup = timeout;
    }

    /// The statistics the mock sends when it receives `QueryStats`.
    pub fn set_stats(&self, stats: Stats) {
        self.lock().stats = Some(stats);
    }

    fn queue(&self, msg: &Message<'_>, reply_length: u32) -> Result<u64, av_driver_proto::Error> {
        let mut buf = vec![0u8; FLT_HEADER_LEN.saturating_add(msg.encoded_len())];
        let body = buf
            .get_mut(FLT_HEADER_LEN..)
            .ok_or(av_driver_proto::Error::BufferTooSmall)?;
        msg.encode(body)?;
        let mut state = self.lock();
        let id = state.next_id;
        state.next_id = id.saturating_add(1);
        MessageHeader {
            reply_length,
            message_id: id,
        }
        .write(&mut buf)?;
        if reply_length != 0 {
            let deadline = after(state.timeout);
            state.waiting.insert(id, deadline);
        }
        state.inbox.push_back((id, buf));
        drop(state);
        self.changed.notify_all();
        Ok(id)
    }

    /// Queues a request as the driver would send it; returns its Filter Manager message ID.
    /// The request waits for the driver timeout from now.
    pub fn push_exec_request(
        &self,
        request: &ExecRequest<'_>,
    ) -> Result<u64, av_driver_proto::Error> {
        let reply_length =
            u32::try_from(EXEC_VERDICT_LEN).map_err(|_| av_driver_proto::Error::OutOfRange)?;
        self.queue(&Message::ExecRequest(*request), reply_length)
    }

    /// Queues a statistics message (no reply expected).
    pub fn push_stats(&self, stats: &Stats) -> Result<u64, av_driver_proto::Error> {
        self.queue(&Message::Stats(*stats), 0)
    }

    /// Queues raw bytes as one `FilterGetMessage` result (header included), e.g. garbage.
    pub fn push_raw(&self, bytes: Vec<u8>) {
        self.lock().inbox.push_back((0, bytes));
        self.changed.notify_all();
    }

    /// Simulates the driver unloading: every call fails with [`PortError::Disconnected`].
    pub fn disconnect(&self) {
        self.lock().disconnected = true;
        self.changed.notify_all();
    }

    /// The replies received so far.
    pub fn replies(&self) -> Vec<MockReply> {
        self.lock().replies.clone()
    }

    /// Replies the driver's decoder refused.
    pub fn bad_replies(&self) -> usize {
        self.lock().bad_replies
    }

    /// The control messages received so far (decoded).
    pub fn controls(&self) -> Vec<Control> {
        self.lock().controls.clone()
    }

    /// Control messages the driver's decoder refused.
    pub fn bad_controls(&self) -> usize {
        self.lock().bad_controls
    }

    /// Waits until at least `count` replies arrived or `timeout` passed; returns the replies.
    pub fn wait_replies(&self, count: usize, timeout: Duration) -> Vec<MockReply> {
        let end = after(timeout);
        let mut state = self.lock();
        while state.replies.len() < count {
            let now = Instant::now();
            if now >= end {
                break;
            }
            state = self
                .changed
                .wait_timeout(state, end.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        state.replies.clone()
    }

    /// Waits, as the driver's `FltSendMessage` without a reply buffer does, until a
    /// `get_message` has taken message `id` out of the queue. A message nobody took within the
    /// pick-up timeout is removed again and the call fails with [`STATS_NOT_PICKED_UP`].
    fn wait_picked_up(&self, id: u64) -> Result<(), PortError> {
        let mut state = self.lock();
        let end = after(state.stats_pickup);
        loop {
            if !state.inbox.iter().any(|(queued, _)| *queued == id) {
                return Ok(());
            }
            if state.disconnected {
                return Err(PortError::Disconnected);
            }
            let now = Instant::now();
            if now >= end {
                state.inbox.retain(|(queued, _)| *queued != id);
                return Err(STATS_NOT_PICKED_UP);
            }
            state = self
                .changed
                .wait_timeout(state, end.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Number of queued messages nobody has fetched yet.
    pub fn pending_messages(&self) -> usize {
        self.lock().inbox.len()
    }
}

impl Port for MockPort {
    fn get_message(&self, buf: &mut [u8], wait: Duration) -> Result<Option<usize>, PortError> {
        let end = after(wait);
        let mut state = self.lock();
        loop {
            if state.disconnected {
                return Err(PortError::Disconnected);
            }
            if let Some((_, msg)) = state.inbox.pop_front() {
                drop(state);
                // A `QueryStats` call may be waiting for this pick-up.
                self.changed.notify_all();
                let dest = buf.get_mut(..msg.len()).ok_or(PortError::BufferTooSmall)?;
                dest.copy_from_slice(&msg);
                return Ok(Some(msg.len()));
            }
            let now = Instant::now();
            if now >= end {
                return Ok(None);
            }
            state = self
                .changed
                .wait_timeout(state, end.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn reply(&self, buf: &[u8]) -> Result<(), PortError> {
        let at = Instant::now();
        let mut state = self.lock();
        if state.disconnected {
            return Err(PortError::Disconnected);
        }
        // The driver receives the reply without the Filter Manager header and accepts exactly
        // one verdict message of the agreed length.
        let decoded = ReplyHeader::split(buf)
            .ok()
            .and_then(|(header, rest)| decode_exec_verdict(rest).ok().map(|v| (header, v)));
        let Some((header, verdict)) = decoded else {
            state.bad_replies = state.bad_replies.saturating_add(1);
            drop(state);
            self.changed.notify_all();
            return Err(PortError::Invalid);
        };
        let in_time = state
            .waiting
            .remove(&header.message_id)
            .is_some_and(|deadline| at <= deadline);
        state.replies.push(MockReply {
            message_id: header.message_id,
            verdict,
            at,
            in_time,
        });
        drop(state);
        self.changed.notify_all();
        if in_time {
            Ok(())
        } else {
            Err(PortError::NoWaiter)
        }
    }

    fn send(&self, input: &[u8]) -> Result<(), PortError> {
        let control = {
            let mut state = self.lock();
            if state.disconnected {
                return Err(PortError::Disconnected);
            }
            match decode_control(input) {
                Ok(control) => {
                    state.controls.push(control);
                    control
                }
                Err(_) => {
                    state.bad_controls = state.bad_controls.saturating_add(1);
                    return Err(PortError::Invalid);
                }
            }
        };
        {
            let handler = self.handler.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(handler) = handler.as_ref() {
                handler(&control)?;
            }
        }
        if control == Control::QueryStats {
            let stats = self.lock().stats;
            if let Some(stats) = stats {
                let id = self.push_stats(&stats).map_err(|_| PortError::Invalid)?;
                return self.wait_picked_up(id);
            }
        }
        Ok(())
    }
}
