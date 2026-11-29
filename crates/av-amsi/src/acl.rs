// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Platform-neutral classification of the provider DLL's location (`register` refuses unsafe
//! paths, `docs/THREAT_MODEL.md` T-90).
//!
//! Every AMSI host — including elevated and SYSTEM processes — loads the registered DLL, and COM
//! loads it with `LOAD_WITH_ALTERED_SEARCH_PATH`, so its own directory is searched first for its
//! dependencies. A location that a non-administrator can change is therefore a privilege
//! escalation. The Windows side reads the owner and DACL of the DLL and of every ancestor
//! directory into [`ObjectSecurity`]; [`check_dll_location`] decides:
//!
//! - every object must be owned by SYSTEM, Administrators or TrustedInstaller and must not be a
//!   reparse point; a missing (null) DACL grants everyone full access and is refused;
//! - no allow ACE that applies to the object (inherit-only ACEs are skipped) may grant a
//!   non-administrator principal a right in the role's dangerous set:
//!   - the DLL: write/append data, delete, change permissions or owner;
//!   - its directory: add files or subdirectories (DLL planting), delete children, delete, change
//!     permissions or owner;
//!   - higher ancestors: delete children, delete, change permissions or owner — i.e. anything
//!     that could rename or replace an existing path component. Creating *new* entries in an
//!     ancestor (Authenticated Users may create folders in `C:\`) cannot redirect the existing
//!     path and is allowed, otherwise no location on a default Windows install would qualify.
//!
//! Deny ACEs are ignored (that can only make the check stricter).
#![deny(clippy::indexing_slicing)]

/// `FILE_WRITE_DATA` / `FILE_ADD_FILE`.
pub const FILE_WRITE_DATA: u32 = 0x0002;
/// `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY`.
pub const FILE_APPEND_DATA: u32 = 0x0004;
/// `FILE_DELETE_CHILD`.
pub const FILE_DELETE_CHILD: u32 = 0x0040;
/// `DELETE`.
pub const DELETE: u32 = 0x0001_0000;
/// `WRITE_DAC`.
pub const WRITE_DAC: u32 = 0x0004_0000;
/// `WRITE_OWNER`.
pub const WRITE_OWNER: u32 = 0x0008_0000;
/// `MAXIMUM_ALLOWED`.
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// `GENERIC_ALL`.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;

/// Where an object sits on the DLL's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The DLL file itself.
    Dll,
    /// The directory that contains the DLL.
    DllDirectory,
    /// Any higher directory, up to the volume root.
    Ancestor,
}

impl Role {
    /// Access rights that a non-administrator must not hold on an object in this role.
    #[must_use]
    pub fn dangerous_rights(self) -> u32 {
        let common = DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL;
        match self {
            Self::Dll => common | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE,
            Self::DllDirectory => {
                common | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | GENERIC_WRITE
            }
            Self::Ancestor => common | FILE_DELETE_CHILD,
        }
    }
}

/// One access-control entry, as read from the object's DACL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ace {
    /// An allow ACE (deny and audit ACEs are ignored by the check).
    pub allow: bool,
    /// `INHERIT_ONLY_ACE`: applies to children created later, not to this object.
    pub inherit_only: bool,
    /// The trustee is SYSTEM, Administrators, TrustedInstaller or `OWNER RIGHTS` (with a trusted
    /// owner). Unknown or unparsable trustees are not trusted.
    pub trusted: bool,
    /// Access mask.
    pub mask: u32,
}

/// Security-relevant facts about one object on the DLL's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectSecurity {
    /// Display path (for messages).
    pub path: String,
    /// Role on the path.
    pub role: Role,
    /// Owned by SYSTEM, Administrators or TrustedInstaller.
    pub owner_trusted: bool,
    /// The object is a reparse point (symlink, junction, mount point).
    pub reparse_point: bool,
    /// The DACL (`None` = null DACL: everyone has full access).
    pub dacl: Option<Vec<Ace>>,
}

/// Checks the DLL and all its ancestors (`objects` lists the DLL first, then each directory
/// up to the root).
///
/// # Errors
/// A description of the first unsafe object.
pub fn check_dll_location(objects: &[ObjectSecurity]) -> Result<(), String> {
    if !objects.first().is_some_and(|o| o.role == Role::Dll) {
        return Err("internal: the DLL itself was not inspected".to_owned());
    }
    for o in objects {
        if o.reparse_point {
            return Err(format!("{} is a reparse point (link or junction)", o.path));
        }
        if !o.owner_trusted {
            return Err(format!(
                "{} is not owned by SYSTEM, Administrators or TrustedInstaller",
                o.path
            ));
        }
        let Some(dacl) = &o.dacl else {
            return Err(format!("{} has no DACL (everyone has full access)", o.path));
        };
        let dangerous = o.role.dangerous_rights();
        if let Some(ace) = dacl
            .iter()
            .find(|a| a.allow && !a.inherit_only && !a.trusted && a.mask & dangerous != 0)
        {
            return Err(format!(
                "{} grants a non-administrator access mask {:#x} (write, delete or permission change)",
                o.path, ace.mask
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ_EXECUTE: u32 = 0x0012_00a9;
    const FULL: u32 = 0x001f_01ff;
    const MODIFY: u32 = 0x0013_01bf;

    fn ace(trusted: bool, mask: u32) -> Ace {
        Ace {
            allow: true,
            inherit_only: false,
            trusted,
            mask,
        }
    }

    fn obj(path: &str, role: Role, dacl: Vec<Ace>) -> ObjectSecurity {
        ObjectSecurity {
            path: path.to_owned(),
            role,
            owner_trusted: true,
            reparse_point: false,
            dacl: Some(dacl),
        }
    }

    /// `C:\Program Files\AvProject\av_amsi.dll` with default-like ACLs: admins full, users
    /// read/execute; `C:\` lets Authenticated Users create folders.
    fn program_files() -> Vec<ObjectSecurity> {
        let admin_user = vec![ace(true, FULL), ace(false, READ_EXECUTE)];
        let mut root = admin_user.clone();
        root.push(ace(false, FILE_APPEND_DATA));
        root.push(Ace {
            inherit_only: true,
            ..ace(false, FILE_WRITE_DATA)
        });
        vec![
            obj(
                r"C:\Program Files\AvProject\av_amsi.dll",
                Role::Dll,
                admin_user.clone(),
            ),
            obj(
                r"C:\Program Files\AvProject",
                Role::DllDirectory,
                admin_user.clone(),
            ),
            obj(r"C:\Program Files", Role::Ancestor, admin_user),
            obj(r"C:\", Role::Ancestor, root),
        ]
    }

    #[test]
    fn administrator_only_location_is_accepted() {
        assert_eq!(check_dll_location(&program_files()), Ok(()));
    }

    #[test]
    fn user_writable_dll_or_directory_is_refused() {
        let mut p = program_files();
        p[0].dacl.as_mut().unwrap().push(ace(false, MODIFY));
        assert!(check_dll_location(&p).unwrap_err().contains("av_amsi.dll"));
        for right in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_DELETE_CHILD,
            GENERIC_WRITE,
        ] {
            let mut p = program_files();
            p[1].dacl.as_mut().unwrap().push(ace(false, right));
            let e = check_dll_location(&p).unwrap_err();
            assert!(e.starts_with(r"C:\Program Files\AvProject "), "{e}");
        }
    }

    #[test]
    fn ancestor_that_allows_renaming_a_component_is_refused() {
        for right in [
            DELETE,
            FILE_DELETE_CHILD,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_ALL,
        ] {
            let mut p = program_files();
            p[3].dacl.as_mut().unwrap().push(ace(false, right));
            assert!(check_dll_location(&p).is_err(), "{right:#x}");
        }
        // Creating new entries in an ancestor is harmless; so is a deny ACE.
        let mut p = program_files();
        p[2].dacl
            .as_mut()
            .unwrap()
            .push(ace(false, FILE_WRITE_DATA | FILE_APPEND_DATA));
        p[2].dacl.as_mut().unwrap().push(Ace {
            allow: false,
            ..ace(false, FULL)
        });
        assert_eq!(check_dll_location(&p), Ok(()));
    }

    #[test]
    fn inherit_only_entries_do_not_apply_to_the_object() {
        let mut p = program_files();
        p[1].dacl.as_mut().unwrap().push(Ace {
            inherit_only: true,
            ..ace(false, FULL)
        });
        assert_eq!(check_dll_location(&p), Ok(()));
    }

    #[test]
    fn owner_reparse_point_and_null_dacl_are_refused() {
        let mut p = program_files();
        p[2].owner_trusted = false;
        assert!(check_dll_location(&p).unwrap_err().contains("not owned"));
        let mut p = program_files();
        p[1].reparse_point = true;
        assert!(
            check_dll_location(&p)
                .unwrap_err()
                .contains("reparse point")
        );
        let mut p = program_files();
        p[0].dacl = None;
        assert!(check_dll_location(&p).unwrap_err().contains("no DACL"));
        assert!(check_dll_location(&[]).is_err());
        assert!(check_dll_location(&program_files()[1..]).is_err());
    }
}
