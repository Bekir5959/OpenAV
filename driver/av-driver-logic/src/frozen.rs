// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Frozen processes (Phase 13 WP 5, D-441): what the driver denies a process the service has
//! convicted and suspended.
//!
//! The service freezes the processes of a convicted tree (`Control::FreezePid`) when it suspends
//! them. Suspension stops their threads, but a thread resumed by another process, a handle
//! duplicated before the suspension or a child created in the gap could still change files. In
//! `Enforce` mode the driver therefore denies, for a frozen requestor: opens that can modify a file
//! (write, append, delete, security or attribute rights, any create disposition other than
//! "open", delete-on-close), writes, set-information requests (rename, delete, size, link) and
//! process creations. Reading stays possible. In the other modes nothing is denied. The table
//! of frozen PIDs is the same fixed, lock-free table as the protected processes
//! ([`crate::protected::ProtectedPids`]); exited processes leave it in the process-exit
//! notification.

use crate::policy::{Action, Mode};

/// `FILE_WRITE_DATA`.
pub const FILE_WRITE_DATA: u32 = 0x0002;
/// `FILE_APPEND_DATA`.
pub const FILE_APPEND_DATA: u32 = 0x0004;
/// `FILE_WRITE_EA`.
pub const FILE_WRITE_EA: u32 = 0x0010;
/// `FILE_WRITE_ATTRIBUTES`.
pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
/// `DELETE`.
pub const DELETE: u32 = 0x0001_0000;
/// `WRITE_DAC`.
pub const WRITE_DAC: u32 = 0x0004_0000;
/// `WRITE_OWNER`.
pub const WRITE_OWNER: u32 = 0x0008_0000;
/// `MAXIMUM_ALLOWED`: may grant any of the rights above.
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// `GENERIC_ALL`.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;

/// Every access right that lets the opener change a file.
pub const MODIFYING_ACCESS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | MAXIMUM_ALLOWED
    | GENERIC_ALL
    | GENERIC_WRITE;

/// `FILE_OPEN`: the only create disposition that never creates, replaces or truncates a file.
pub const FILE_OPEN: u32 = 1;
/// `FILE_DELETE_ON_CLOSE` (create option).
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

/// Whether an `IRP_MJ_CREATE` with this desired access and `Parameters.Create.Options` (the
/// disposition in the high 8 bits, the options in the low 24) can change a file.
#[must_use]
pub const fn create_modifies(desired_access: u32, options: u32) -> bool {
    let disposition = options >> 24;
    desired_access & MODIFYING_ACCESS != 0
        || disposition != FILE_OPEN
        || options & FILE_DELETE_ON_CLOSE != 0
}

/// What happens to a modifying operation (or a process creation) of a process: denied only when
/// the process is frozen and the mode is `Enforce`.
#[must_use]
pub fn frozen_action(mode: Mode, frozen: bool) -> Action {
    if frozen && mode == Mode::Enforce {
        Action::Deny
    } else {
        Action::Allow
    }
}

/// What the process-creation notification does with a new process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreationDecision {
    /// Let it start without asking.
    Pass,
    /// Deny it at once: the creator is frozen (enforce mode).
    Deny,
    /// Ask the client for a verdict about the new process's image (`ExecFlags::PROCESS`).
    Ask,
}

/// Who creates a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Creator {
    /// The creator is the connected client or a process it protects (its workers): never asked,
    /// so the service cannot wait on itself.
    pub trusted: bool,
    /// The creator is the System process (PID 4).
    pub system: bool,
    /// The creator is frozen.
    pub frozen: bool,
}

/// The decision for one process creation in `mode`.
#[must_use]
pub fn creation_decision(mode: Mode, creator: Creator) -> CreationDecision {
    if frozen_action(mode, creator.frozen) == Action::Deny {
        return CreationDecision::Deny;
    }
    if mode == Mode::Off || creator.trusted || creator.system {
        return CreationDecision::Pass;
    }
    CreationDecision::Ask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creation_decisions() {
        let plain = Creator {
            trusted: false,
            system: false,
            frozen: false,
        };
        assert_eq!(
            creation_decision(Mode::Enforce, plain),
            CreationDecision::Ask
        );
        assert_eq!(creation_decision(Mode::Audit, plain), CreationDecision::Ask);
        assert_eq!(creation_decision(Mode::Off, plain), CreationDecision::Pass);
        let frozen = Creator {
            frozen: true,
            ..plain
        };
        assert_eq!(
            creation_decision(Mode::Enforce, frozen),
            CreationDecision::Deny
        );
        assert_eq!(
            creation_decision(Mode::Audit, frozen),
            CreationDecision::Ask
        );
        for creator in [
            Creator {
                trusted: true,
                ..plain
            },
            Creator {
                system: true,
                ..plain
            },
        ] {
            assert_eq!(
                creation_decision(Mode::Enforce, creator),
                CreationDecision::Pass
            );
        }
    }

    const fn options(disposition: u32, flags: u32) -> u32 {
        (disposition << 24) | flags
    }

    #[test]
    fn reading_opens_do_not_modify() {
        // FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN.
        assert!(!create_modifies(0x0010_0081, options(FILE_OPEN, 0x20)));
        // GENERIC_READ | GENERIC_EXECUTE.
        assert!(!create_modifies(0xa000_0000, options(FILE_OPEN, 0)));
    }

    #[test]
    fn every_modifying_right_and_disposition_is_seen() {
        for right in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_WRITE_EA,
            FILE_WRITE_ATTRIBUTES,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            MAXIMUM_ALLOWED,
            GENERIC_ALL,
            GENERIC_WRITE,
        ] {
            assert!(create_modifies(right, options(FILE_OPEN, 0)), "{right:#x}");
        }
        // FILE_SUPERSEDE, FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF.
        for disposition in [0, 2, 3, 4, 5] {
            assert!(create_modifies(0x8000_0000, options(disposition, 0)));
        }
        assert!(create_modifies(
            0x8000_0000,
            options(FILE_OPEN, FILE_DELETE_ON_CLOSE)
        ));
    }

    #[test]
    fn only_a_frozen_process_in_enforce_mode_is_denied() {
        assert_eq!(frozen_action(Mode::Enforce, true), Action::Deny);
        assert_eq!(frozen_action(Mode::Enforce, false), Action::Allow);
        assert_eq!(frozen_action(Mode::Audit, true), Action::Allow);
        assert_eq!(frozen_action(Mode::Off, true), Action::Allow);
    }
}
