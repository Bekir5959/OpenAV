// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Handle rights removed from handles that other processes open to a protected process (D-204).
//!
//! The values are the documented Windows access rights ("Process Security and Access Rights",
//! "Thread Security and Access Rights"; `winnt.h`). The kernel headers define only some of them;
//! `av-driver` checks those against the header values at compile time.

/// `PROCESS_TERMINATE`.
pub const PROCESS_TERMINATE: u32 = 0x0001;
/// `PROCESS_CREATE_THREAD`.
pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
/// `PROCESS_VM_OPERATION`.
pub const PROCESS_VM_OPERATION: u32 = 0x0008;
/// `PROCESS_VM_WRITE`.
pub const PROCESS_VM_WRITE: u32 = 0x0020;
/// `PROCESS_DUP_HANDLE`.
pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
/// `PROCESS_SET_INFORMATION`.
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
/// `PROCESS_SUSPEND_RESUME`.
pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;

/// `THREAD_TERMINATE`.
pub const THREAD_TERMINATE: u32 = 0x0001;
/// `THREAD_SUSPEND_RESUME`.
pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;
/// `THREAD_SET_CONTEXT`.
pub const THREAD_SET_CONTEXT: u32 = 0x0010;
/// `THREAD_SET_INFORMATION`.
pub const THREAD_SET_INFORMATION: u32 = 0x0020;
/// `THREAD_IMPERSONATE`.
pub const THREAD_IMPERSONATE: u32 = 0x0100;
/// `THREAD_DIRECT_IMPERSONATION`.
pub const THREAD_DIRECT_IMPERSONATION: u32 = 0x0200;
/// `THREAD_SET_LIMITED_INFORMATION`.
pub const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;

/// Process rights that would let another process stop, suspend, write into, inject into or steal
/// handles from a protected process. Reading (`PROCESS_QUERY_*`, `PROCESS_VM_READ`, `SYNCHRONIZE`)
/// stays allowed: Task Manager, debuggers' attach probes and our own tooling rely on it, and it
/// does not let an attacker stop the protection.
pub const DENIED_PROCESS_RIGHTS: u32 = PROCESS_TERMINATE
    | PROCESS_CREATE_THREAD
    | PROCESS_VM_OPERATION
    | PROCESS_VM_WRITE
    | PROCESS_DUP_HANDLE
    | PROCESS_SET_INFORMATION
    | PROCESS_SUSPEND_RESUME;

/// Thread rights that would let another process stop, suspend, hijack (context) or impersonate
/// through a thread of a protected process.
pub const DENIED_THREAD_RIGHTS: u32 = THREAD_TERMINATE
    | THREAD_SUSPEND_RESUME
    | THREAD_SET_CONTEXT
    | THREAD_SET_INFORMATION
    | THREAD_IMPERSONATE
    | THREAD_DIRECT_IMPERSONATION
    | THREAD_SET_LIMITED_INFORMATION;

/// The kind of object a handle is opened to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// A process object.
    Process,
    /// A thread object.
    Thread,
}

/// Who opens the handle, as the object-manager callback sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opener {
    /// The handle is a kernel handle (`OB_PRE_OPERATION_INFORMATION::KernelHandle`).
    pub kernel_handle: bool,
    /// The opening process is the target process itself (or the thread's own process).
    pub same_process: bool,
    /// The target process is in the protected table.
    pub target_protected: bool,
}

/// The access mask to grant: `desired` minus the denied rights when another process opens a user
/// handle to a protected process; `desired` unchanged otherwise.
///
/// Kernel handles are never touched (the kernel and drivers need full access, and stripping it
/// can break system components); a process may always open itself.
#[must_use]
pub const fn filter_access(kind: ObjectKind, opener: Opener, desired: u32) -> u32 {
    if opener.kernel_handle || opener.same_process || !opener.target_protected {
        return desired;
    }
    match kind {
        ObjectKind::Process => desired & !DENIED_PROCESS_RIGHTS,
        ObjectKind::Thread => desired & !DENIED_THREAD_RIGHTS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: Opener = Opener {
        kernel_handle: false,
        same_process: false,
        target_protected: true,
    };
    /// `PROCESS_ALL_ACCESS` (`STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFF`).
    const PROCESS_ALL_ACCESS: u32 = 0x000F_0000 | 0x0010_0000 | 0xFFFF;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_VM_READ: u32 = 0x0010;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    #[test]
    fn all_access_from_another_process_loses_exactly_the_denied_rights() {
        let granted = filter_access(ObjectKind::Process, OTHER, PROCESS_ALL_ACCESS);
        assert_eq!(granted, PROCESS_ALL_ACCESS & !DENIED_PROCESS_RIGHTS);
        for right in [
            PROCESS_TERMINATE,
            PROCESS_CREATE_THREAD,
            PROCESS_VM_OPERATION,
            PROCESS_VM_WRITE,
            PROCESS_DUP_HANDLE,
            PROCESS_SET_INFORMATION,
            PROCESS_SUSPEND_RESUME,
        ] {
            assert_eq!(granted & right, 0, "right {right:#x} must be removed");
        }
        for right in [
            PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_VM_READ,
            SYNCHRONIZE,
        ] {
            assert_eq!(granted & right, right, "right {right:#x} must stay");
        }
    }

    #[test]
    fn thread_rights_are_stripped_for_another_process() {
        let granted = filter_access(ObjectKind::Thread, OTHER, 0x001F_FFFF);
        assert_eq!(granted & DENIED_THREAD_RIGHTS, 0);
        // THREAD_QUERY_LIMITED_INFORMATION (0x0800) and SYNCHRONIZE stay.
        assert_eq!(granted & 0x0800, 0x0800);
        assert_eq!(granted & SYNCHRONIZE, SYNCHRONIZE);
    }

    #[test]
    fn kernel_handles_self_access_and_unprotected_targets_are_untouched() {
        for opener in [
            Opener {
                kernel_handle: true,
                ..OTHER
            },
            Opener {
                same_process: true,
                ..OTHER
            },
            Opener {
                target_protected: false,
                ..OTHER
            },
        ] {
            for kind in [ObjectKind::Process, ObjectKind::Thread] {
                assert_eq!(
                    filter_access(kind, opener, PROCESS_ALL_ACCESS),
                    PROCESS_ALL_ACCESS
                );
            }
        }
    }

    #[test]
    fn a_harmless_request_is_unchanged() {
        let desired = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
        assert_eq!(filter_access(ObjectKind::Process, OTHER, desired), desired);
    }

    #[test]
    fn documented_values() {
        // Spot-check against the documented numeric values (winnt.h).
        assert_eq!(DENIED_PROCESS_RIGHTS, 0x0A6B);
        assert_eq!(DENIED_THREAD_RIGHTS, 0x0733);
    }
}
