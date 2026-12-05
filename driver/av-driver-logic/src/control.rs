// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Control messages from the user-mode client (D-203, D-205).
//!
//! The kernel crate captures the message with `MmCopyMemory` (no SEH in Rust) and hands the copy
//! here. The answer is an NTSTATUS only — the message-notify output buffer is a raw user pointer
//! the driver never writes; `QueryStats` is answered with a separate driver→user `Stats` message.

use av_driver_proto::{Control, MAX_CONTROL_LEN, Mode as WireMode, decode_control};

use crate::client::ClientCell;
use crate::policy::{Mode, ModeCell};
use crate::protected::{ProtectError, ProtectedPids};

/// What the message-notify callback returns (mapped to an NTSTATUS by the kernel crate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlResult {
    /// Applied (`STATUS_SUCCESS`).
    Done,
    /// The client asked for statistics: send a `Stats` message, then report its result.
    SendStats,
    /// Malformed, oversized or out-of-range (`STATUS_INVALID_PARAMETER`).
    Invalid,
    /// The sender is not the connected client (`STATUS_ACCESS_DENIED`).
    NotClient,
    /// The protected or frozen table is full (`STATUS_INSUFFICIENT_RESOURCES`).
    TableFull,
}

/// The driver's state that control messages change.
#[derive(Debug, Clone, Copy)]
pub struct ControlTargets<'a> {
    /// The connected client.
    pub client: &'a ClientCell,
    /// The policy mode.
    pub mode: &'a ModeCell,
    /// The protected processes.
    pub protected: &'a ProtectedPids,
    /// The frozen processes (Phase 13 WP 5, D-441).
    pub frozen: &'a ProtectedPids,
}

/// Maps the wire mode to the policy mode.
#[must_use]
pub const fn mode_from_wire(mode: WireMode) -> Mode {
    match mode {
        WireMode::Off => Mode::Off,
        WireMode::Audit => Mode::Audit,
        WireMode::Enforce => Mode::Enforce,
    }
}

/// Maps the policy mode to the wire mode.
#[must_use]
pub const fn mode_to_wire(mode: Mode) -> WireMode {
    match mode {
        Mode::Off => WireMode::Off,
        Mode::Audit => WireMode::Audit,
        Mode::Enforce => WireMode::Enforce,
    }
}

/// Whether a message of `len` bytes may be captured at all (checked before any copy).
#[must_use]
pub const fn acceptable_len(len: usize) -> bool {
    len > 0 && len <= MAX_CONTROL_LEN
}

/// Applies one captured control message sent by process `sender_pid`.
pub fn handle(captured: &[u8], sender_pid: u64, targets: ControlTargets<'_>) -> ControlResult {
    if !targets.client.is_client(sender_pid) {
        return ControlResult::NotClient;
    }
    let Ok(control) = decode_control(captured) else {
        return ControlResult::Invalid;
    };
    match control {
        Control::SetMode(mode) => {
            targets.mode.set(mode_from_wire(mode));
            ControlResult::Done
        }
        Control::ProtectPid(pid) => match targets.protected.insert(pid) {
            Ok(()) => ControlResult::Done,
            Err(ProtectError::InvalidPid) => ControlResult::Invalid,
            Err(ProtectError::Full) => ControlResult::TableFull,
        },
        Control::UnprotectPid(pid) => {
            // The client's own entry stays while it is connected: unprotecting itself would let
            // any administrator process terminate the service without a trace.
            if pid == sender_pid {
                return ControlResult::Invalid;
            }
            let _ = targets.protected.remove(pid);
            ControlResult::Done
        }
        Control::QueryStats => ControlResult::SendStats,
        Control::FreezePid(pid) => {
            // A protected process (the client and the processes it registered) is never frozen:
            // freezing the service would stop its own file writes.
            if targets.protected.contains(pid) {
                return ControlResult::Invalid;
            }
            match targets.frozen.insert(pid) {
                Ok(()) => ControlResult::Done,
                Err(ProtectError::InvalidPid) => ControlResult::Invalid,
                Err(ProtectError::Full) => ControlResult::TableFull,
            }
        }
        Control::UnfreezePid(pid) => {
            let _ = targets.frozen.remove(pid);
            ControlResult::Done
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_driver_proto::encode_control;

    struct State {
        client: ClientCell,
        mode: ModeCell,
        protected: ProtectedPids,
        frozen: ProtectedPids,
    }

    impl State {
        fn new(client_pid: u64) -> Self {
            let s = Self {
                client: ClientCell::new(),
                mode: ModeCell::new(),
                protected: ProtectedPids::new(),
                frozen: ProtectedPids::new(),
            };
            s.client.connect(client_pid).unwrap();
            s.protected.insert(client_pid).unwrap();
            s
        }
        fn targets(&self) -> ControlTargets<'_> {
            ControlTargets {
                client: &self.client,
                mode: &self.mode,
                protected: &self.protected,
                frozen: &self.frozen,
            }
        }
    }

    fn encoded(control: Control) -> ([u8; MAX_CONTROL_LEN], usize) {
        let mut buf = [0u8; MAX_CONTROL_LEN];
        let len = encode_control(&mut buf, &control).unwrap();
        (buf, len)
    }

    #[test]
    fn set_mode_from_the_client() {
        let s = State::new(100);
        for (wire, mode) in [
            (WireMode::Enforce, Mode::Enforce),
            (WireMode::Off, Mode::Off),
            (WireMode::Audit, Mode::Audit),
        ] {
            let (buf, len) = encoded(Control::SetMode(wire));
            assert_eq!(handle(&buf[..len], 100, s.targets()), ControlResult::Done);
            assert_eq!(s.mode.get(), mode);
        }
    }

    #[test]
    fn other_processes_change_nothing() {
        let s = State::new(100);
        let (buf, len) = encoded(Control::SetMode(WireMode::Off));
        assert_eq!(
            handle(&buf[..len], 200, s.targets()),
            ControlResult::NotClient
        );
        assert_eq!(s.mode.get(), Mode::Audit);
        let (buf, len) = encoded(Control::ProtectPid(300));
        assert_eq!(
            handle(&buf[..len], 200, s.targets()),
            ControlResult::NotClient
        );
        assert!(!s.protected.contains(300));
    }

    #[test]
    fn protect_and_unprotect() {
        let s = State::new(100);
        let (buf, len) = encoded(Control::ProtectPid(300));
        assert_eq!(handle(&buf[..len], 100, s.targets()), ControlResult::Done);
        assert!(s.protected.contains(300));
        let (buf, len) = encoded(Control::UnprotectPid(300));
        assert_eq!(handle(&buf[..len], 100, s.targets()), ControlResult::Done);
        assert!(!s.protected.contains(300));
    }

    #[test]
    fn freeze_and_unfreeze() {
        let s = State::new(100);
        let (m, n) = encoded(Control::FreezePid(300));
        assert_eq!(handle(&m[..n], 100, s.targets()), ControlResult::Done);
        assert!(s.frozen.contains(300));
        // Only the client may freeze.
        let (m, n) = encoded(Control::FreezePid(301));
        assert_eq!(handle(&m[..n], 999, s.targets()), ControlResult::NotClient);
        assert!(!s.frozen.contains(301));
        let (m, n) = encoded(Control::UnfreezePid(300));
        assert_eq!(handle(&m[..n], 100, s.targets()), ControlResult::Done);
        assert!(!s.frozen.contains(300));
    }

    #[test]
    fn a_protected_process_is_never_frozen() {
        let s = State::new(100);
        let (m, n) = encoded(Control::FreezePid(100));
        assert_eq!(handle(&m[..n], 100, s.targets()), ControlResult::Invalid);
        assert!(!s.frozen.contains(100));
    }

    #[test]
    fn a_full_frozen_table_is_reported() {
        let s = State::new(100);
        for pid in 1000..1000 + crate::protected::PROTECTED_SLOTS as u64 {
            let (m, n) = encoded(Control::FreezePid(pid));
            assert_eq!(handle(&m[..n], 100, s.targets()), ControlResult::Done);
        }
        let (m, n) = encoded(Control::FreezePid(5000));
        assert_eq!(handle(&m[..n], 100, s.targets()), ControlResult::TableFull);
    }

    #[test]
    fn the_client_cannot_unprotect_itself() {
        let s = State::new(100);
        let (buf, len) = encoded(Control::UnprotectPid(100));
        assert_eq!(
            handle(&buf[..len], 100, s.targets()),
            ControlResult::Invalid
        );
        assert!(s.protected.contains(100));
    }

    #[test]
    fn a_full_table_is_reported() {
        let s = State::new(100);
        let mut pid = 1_000;
        while s.protected.len() < crate::protected::PROTECTED_SLOTS {
            s.protected.insert(pid).unwrap();
            pid += 4;
        }
        let (buf, len) = encoded(Control::ProtectPid(9_999));
        assert_eq!(
            handle(&buf[..len], 100, s.targets()),
            ControlResult::TableFull
        );
    }

    #[test]
    fn query_stats_asks_for_a_stats_message() {
        let s = State::new(100);
        let (buf, len) = encoded(Control::QueryStats);
        assert_eq!(
            handle(&buf[..len], 100, s.targets()),
            ControlResult::SendStats
        );
    }

    #[test]
    fn malformed_messages_are_invalid() {
        let s = State::new(100);
        let (mut buf, len) = encoded(Control::SetMode(WireMode::Enforce));
        assert_eq!(handle(&[], 100, s.targets()), ControlResult::Invalid);
        assert_eq!(
            handle(&buf[..len - 1], 100, s.targets()),
            ControlResult::Invalid
        );
        buf[0] ^= 0xFF; // magic
        assert_eq!(
            handle(&buf[..len], 100, s.targets()),
            ControlResult::Invalid
        );
        assert_eq!(s.mode.get(), Mode::Audit);
    }

    #[test]
    fn length_gate_before_capture() {
        assert!(!acceptable_len(0));
        assert!(acceptable_len(1));
        assert!(acceptable_len(MAX_CONTROL_LEN));
        assert!(!acceptable_len(MAX_CONTROL_LEN + 1));
    }

    #[test]
    fn mode_mapping_round_trips() {
        for mode in [Mode::Off, Mode::Audit, Mode::Enforce] {
            assert_eq!(mode_from_wire(mode_to_wire(mode)), mode);
        }
    }
}
