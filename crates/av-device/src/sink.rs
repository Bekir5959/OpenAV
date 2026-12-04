// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The uniform output side of every sensor: an [`EventSink`] plus the common [`SensorError`].

use std::fmt;
use std::io;
use std::sync::mpsc::{Sender, SyncSender};

use av_core::ChangeEvent;

/// Where a sensor pushes its events.
///
/// Implemented for both `std::sync::mpsc` senders. Prefer a bounded [`SyncSender`]: when the
/// pipeline falls behind, the sensor blocks in `emit` instead of growing a queue, and the
/// operating system buffers for it (the USN journal is durable; `ReadDirectoryChangesW` reports
/// an overflow, which becomes a `ChangeReason::Overflow` event). To stop a sensor that is
/// blocked in `emit`, drop the receiver.
pub trait EventSink {
    /// Delivers one event. Returns `false` when the consumer is gone; the sensor then stops and
    /// returns normally.
    fn emit(&mut self, event: ChangeEvent) -> bool;

    /// The sensor is armed: it reports every change it can see from now on (Phase 9.5 WP 1:
    /// the service reports real-time protection as running only then). Called once per sensor
    /// run; the default ignores it.
    fn armed(&mut self) {}
}

impl EventSink for Sender<ChangeEvent> {
    fn emit(&mut self, event: ChangeEvent) -> bool {
        self.send(event).is_ok()
    }
}

impl EventSink for SyncSender<ChangeEvent> {
    fn emit(&mut self, event: ChangeEvent) -> bool {
        self.send(event).is_ok()
    }
}

/// Adapter that turns a closure into an [`EventSink`] (tests, custom queues).
pub struct FnSink<F>(pub F);

impl<F> fmt::Debug for FnSink<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FnSink")
    }
}

impl<F: FnMut(ChangeEvent) -> bool> EventSink for FnSink<F> {
    fn emit(&mut self, event: ChangeEvent) -> bool {
        (self.0)(event)
    }
}

/// Why a sensor could not start or had to stop.
#[derive(Debug)]
pub enum SensorError {
    /// The operation needs more privileges (the USN journal needs an elevated administrator or
    /// SYSTEM). The message says what was attempted.
    AccessDenied(String),
    /// The volume or directory does not support this sensor (no USN journal on FAT/exFAT/network
    /// volumes): fall back to the directory watcher.
    Unsupported(String),
    /// The USN journal was deleted or disabled while it was being read. An `Overflow` event was
    /// emitted first; restart the sensor or fall back to the directory watcher.
    JournalGone,
    /// The configuration is not usable (for example a path that is not a volume root).
    InvalidConfig(String),
    /// Any other operating-system error.
    Io(io::Error),
}

impl fmt::Display for SensorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied(what) => write!(
                f,
                "access denied: {what} (run elevated as administrator or as SYSTEM)"
            ),
            Self::Unsupported(what) => write!(f, "not supported: {what}"),
            Self::JournalGone => f.write_str("the USN change journal was deleted or disabled"),
            Self::InvalidConfig(what) => write!(f, "invalid sensor configuration: {what}"),
            Self::Io(e) => write!(f, "sensor I/O error: {e}"),
        }
    }
}

impl std::error::Error for SensorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for SensorError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::mpsc;

    use av_core::{ChangeReason, Sensor, VolumeKind};

    use super::*;

    fn event() -> ChangeEvent {
        ChangeEvent {
            path: PathBuf::from("x"),
            file: None,
            reason: ChangeReason::Created,
            sensor: Sensor::Synthetic,
            volume: VolumeKind::default(),
        }
    }

    #[test]
    fn senders_report_a_gone_consumer() {
        let (mut tx, rx) = mpsc::channel();
        assert!(tx.emit(event()));
        assert_eq!(rx.recv().unwrap(), event());
        drop(rx);
        assert!(!tx.emit(event()));

        let (mut tx, rx) = mpsc::sync_channel(1);
        assert!(tx.emit(event()));
        drop(rx);
        assert!(!tx.emit(event()));

        let mut seen = 0;
        let mut sink = FnSink(|_| {
            seen += 1;
            seen < 2
        });
        assert!(sink.emit(event()));
        assert!(!sink.emit(event()));
    }

    #[test]
    fn errors_explain_themselves() {
        let e = SensorError::AccessDenied(r"opening \\.\C:".into());
        assert!(e.to_string().contains("administrator"));
        let e = SensorError::from(io::Error::other("boom"));
        assert!(e.to_string().contains("boom"));
        assert!(std::error::Error::source(&e).is_some());
    }
}
