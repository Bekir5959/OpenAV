// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Sensor contract: how change-event producers plug into the pipeline.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use av_core::ChangeEvent;

/// Locks a mutex, ignoring poisoning: pipeline state stays consistent across a panic because
/// every critical section only performs infallible bookkeeping.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Cooperative cancellation flag shared between the pipeline and its sensors.
#[derive(Debug, Clone, Default)]
pub struct StopToken {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

impl StopToken {
    /// A token that is not stopped.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests the stop and wakes every [`StopToken::wait`].
    pub fn stop(&self) {
        *lock(&self.inner.0) = true;
        self.inner.1.notify_all();
    }

    /// Whether a stop was requested.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        *lock(&self.inner.0)
    }

    /// Sleeps for up to `timeout`, returning early when stopped. Returns `is_stopped()`.
    pub fn wait(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        let mut stopped = lock(&self.inner.0);
        while !*stopped {
            let Some(left) = timeout
                .checked_sub(start.elapsed())
                .filter(|d| !d.is_zero())
            else {
                break;
            };
            stopped = self
                .inner
                .1
                .wait_timeout(stopped, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *stopped
    }
}

/// The pipeline no longer accepts events (it was shut down).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineStopped;

impl fmt::Display for PipelineStopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the real-time pipeline is stopped")
    }
}

impl std::error::Error for PipelineStopped {}

/// A sensor failure. The pipeline counts it (`Metrics::sensor_errors`) and reports it as
/// [`Notice::SensorFailed`](crate::Notice::SensorFailed).
#[derive(Debug)]
pub struct SensorError {
    context: String,
    source: Option<io::Error>,
}

impl SensorError {
    /// An error described by a message only.
    #[must_use]
    pub fn new(context: impl Into<String>) -> Self {
        Self {
            context: context.into(),
            source: None,
        }
    }

    /// An I/O error with context.
    #[must_use]
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self {
            context: context.into(),
            source: Some(source),
        }
    }
}

impl fmt::Display for SensorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            Some(e) => write!(f, "{}: {e}", self.context),
            None => f.write_str(&self.context),
        }
    }
}

impl std::error::Error for SensorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// A producer of [`ChangeEvent`]s (USN journal reader, directory watcher, device arrival
/// listener, inotify, ...).
///
/// The pipeline runs each sensor on its own thread. `run` must
///
/// * push events with [`EventSender::send`] — which never blocks on a full pipeline: overload
///   is absorbed by coalescing and by counted rescans;
/// * report lost events as `ChangeReason::Overflow` with the affected directory or volume root
///   as the path (an empty path means "everything");
/// * call [`EventSender::invalidate_all`] when previously reported state can no longer be
///   trusted (e.g. the USN journal id changed — THREAT_MODEL T-38);
/// * return soon (well under a second) after `stop` is set or `send` fails.
pub trait Sensor: Send {
    /// Runs until stopped or failed.
    fn run(self: Box<Self>, tx: EventSender, stop: StopToken) -> Result<(), SensorError>;
}

/// Adapter turning a closure into a [`Sensor`].
pub struct FnSensor<F>(pub F);

impl<F> fmt::Debug for FnSensor<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FnSensor")
    }
}

impl<F> Sensor for FnSensor<F>
where
    F: FnOnce(EventSender, StopToken) -> Result<(), SensorError> + Send,
{
    fn run(self: Box<Self>, tx: EventSender, stop: StopToken) -> Result<(), SensorError> {
        (self.0)(tx, stop)
    }
}

/// Handle for pushing events into a pipeline. Cheap to clone.
#[derive(Clone)]
pub struct EventSender {
    pub(crate) shared: Arc<crate::pipeline::Shared>,
    /// Set once this sensor has said it is armed (`None` for embedder senders, which are not
    /// sensors).
    pub(crate) armed_once: Option<Arc<AtomicBool>>,
}

impl fmt::Debug for EventSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EventSender")
    }
}

impl EventSender {
    /// Hands one event to the pipeline. Does not block on overload. Fails only after the
    /// pipeline has stopped (the event is then counted as abandoned).
    pub fn send(&self, event: ChangeEvent) -> Result<(), PipelineStopped> {
        self.shared.send(event)
    }

    /// Drops the whole verdict cache (journal id change, rule update). Returns the number of
    /// entries removed.
    pub fn invalidate_all(&self) -> usize {
        self.shared.invalidate_all()
    }

    /// Says that this sensor is armed: from now on it reports every change it can see
    /// (watches set, first request issued). Counted once per sensor; a no-op on a sender that
    /// is not a sensor's. See [`crate::Readiness`].
    pub fn armed(&self) {
        if let Some(flag) = &self.armed_once
            && !flag.swap(true, Ordering::AcqRel)
        {
            self.shared.sensor_armed();
        }
    }
}

/// A scripted sensor for tests and manual rescans: emits its events in order, then idles until
/// stopped.
#[derive(Debug, Clone, Default)]
pub struct SyntheticSensor {
    events: Vec<ChangeEvent>,
    interval: Duration,
}

impl SyntheticSensor {
    /// A sensor that emits `events` as fast as possible.
    #[must_use]
    pub fn new(events: Vec<ChangeEvent>) -> Self {
        Self {
            events,
            interval: Duration::ZERO,
        }
    }

    /// Waits `interval` between two events.
    #[must_use]
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }
}

impl Sensor for SyntheticSensor {
    fn run(self: Box<Self>, tx: EventSender, stop: StopToken) -> Result<(), SensorError> {
        tx.armed();
        for event in self.events {
            if stop.is_stopped() || tx.send(event).is_err() {
                return Ok(());
            }
            if !self.interval.is_zero() && stop.wait(self.interval) {
                return Ok(());
            }
        }
        while !stop.wait(Duration::from_secs(3_600)) {}
        Ok(())
    }
}
