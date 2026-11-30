// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Which section creations are decision points (D-201).
//!
//! `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` reaches the filter before the memory manager
//! creates a section for a file. With `SyncType == SyncTypeCreateSection` its parameters carry the
//! requested page protection and the section's allocation attributes. An image section
//! (`SEC_IMAGE`) is what the loader creates for every EXE (before the process exists) and every
//! DLL; a data section with an executable protection is a manual mapping of code. Both are decision
//! points; everything else (data sections for reading, `SyncTypeOther`) is passed through.

/// `SEC_IMAGE` (`winnt.h` / `wdm.h`).
pub const SEC_IMAGE: u32 = 0x0100_0000;
/// `PAGE_EXECUTE`.
pub const PAGE_EXECUTE: u32 = 0x10;
/// `PAGE_EXECUTE_READ`.
pub const PAGE_EXECUTE_READ: u32 = 0x20;
/// `PAGE_EXECUTE_READWRITE`.
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
/// `PAGE_EXECUTE_WRITECOPY`.
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
/// Any executable protection.
pub const PAGE_EXECUTE_ANY: u32 =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// The kind of executable mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecKind {
    /// An image section (`SEC_IMAGE`): an EXE about to start or a DLL/driver image being loaded.
    Image,
    /// A data section mapped with an executable protection.
    ExecutableData,
}

/// The decision-relevant parameters of one `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionSync {
    /// `SyncType == SyncTypeCreateSection`.
    pub create_section: bool,
    /// `PageProtection`.
    pub page_protection: u32,
    /// `AllocationAttributes`.
    pub allocation_attributes: u32,
}

/// The kind of executable mapping this operation creates, or `None` when it is not a decision
/// point.
#[must_use]
pub const fn exec_kind(sync: SectionSync) -> Option<ExecKind> {
    if !sync.create_section {
        return None;
    }
    if sync.allocation_attributes & SEC_IMAGE != 0 {
        return Some(ExecKind::Image);
    }
    if sync.page_protection & PAGE_EXECUTE_ANY != 0 {
        return Some(ExecKind::ExecutableData);
    }
    None
}

/// Requestor facts that make the filter pass an operation through without asking user mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requestor {
    /// The operation comes from kernel mode (`Data->RequestorMode == KernelMode`).
    pub kernel_mode: bool,
    /// The requesting process is the connected client (T-268).
    pub is_client: bool,
    /// The requesting process is the System process (PID 4).
    pub is_system: bool,
}

/// Whether the requestor is passed through regardless of the mapping (D-201): kernel-mode
/// requests (drivers, the system's own mappings), the System process and the client itself.
#[must_use]
pub const fn pass_through(requestor: Requestor) -> bool {
    requestor.kernel_mode || requestor.is_client || requestor.is_system
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const SEC_COMMIT: u32 = 0x0800_0000;

    fn sync(create: bool, prot: u32, attrs: u32) -> SectionSync {
        SectionSync {
            create_section: create,
            page_protection: prot,
            allocation_attributes: attrs,
        }
    }

    #[test]
    fn image_sections_are_decision_points() {
        assert_eq!(
            exec_kind(sync(true, PAGE_EXECUTE, SEC_IMAGE)),
            Some(ExecKind::Image)
        );
        // The loader's protection value does not matter for an image section.
        assert_eq!(
            exec_kind(sync(true, PAGE_READONLY, SEC_IMAGE)),
            Some(ExecKind::Image)
        );
    }

    #[test]
    fn executable_data_sections_are_decision_points() {
        for prot in [
            PAGE_EXECUTE,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ] {
            assert_eq!(
                exec_kind(sync(true, prot, SEC_COMMIT)),
                Some(ExecKind::ExecutableData)
            );
        }
    }

    #[test]
    fn data_sections_and_other_syncs_pass() {
        assert_eq!(exec_kind(sync(true, PAGE_READONLY, SEC_COMMIT)), None);
        assert_eq!(exec_kind(sync(true, PAGE_READWRITE, 0)), None);
        assert_eq!(exec_kind(sync(false, PAGE_EXECUTE, SEC_IMAGE)), None);
    }

    #[test]
    fn pass_through_rules() {
        let user = Requestor {
            kernel_mode: false,
            is_client: false,
            is_system: false,
        };
        assert!(!pass_through(user));
        assert!(pass_through(Requestor {
            kernel_mode: true,
            ..user
        }));
        assert!(pass_through(Requestor {
            is_client: true,
            ..user
        }));
        assert!(pass_through(Requestor {
            is_system: true,
            ..user
        }));
    }

    #[test]
    fn documented_values() {
        assert_eq!(PAGE_EXECUTE_ANY, 0xF0);
        assert_eq!(SEC_IMAGE, 16_777_216);
    }
}
