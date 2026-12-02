// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Whether a program may be started elevated (audit B-19, D-327): only when the program and
//! every directory above it can be changed by administrators alone. An administrator who
//! approves a UAC prompt for `av-cli.exe` next to the app must run the installed program, not
//! one a user dropped into a writable folder. The rule is the service's installation check
//! (D-231, `av-service::install::offending`), here without an installing user: only
//! SYSTEM, Administrators and TrustedInstaller may own or change these objects.

/// SYSTEM, BUILTIN\Administrators, NT SERVICE\TrustedInstaller.
pub const ADMIN_SIDS: &[&str] = &[
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
/// `FILE_WRITE_DATA` / `FILE_ADD_FILE`.
const WRITE_DATA: u32 = 0x0002;
/// `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY`.
const APPEND_DATA: u32 = 0x0004;
const DELETE_CHILD: u32 = 0x0040;

/// What an object is to the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A directory above the program's directory: renaming or replacing what is below it.
    Ancestor,
    /// The program's directory: also adding files to it.
    ProgramDir,
    /// The program file: writing, deleting or re-securing it.
    Program,
}

impl Role {
    fn dangerous(self) -> u32 {
        let base = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
        match self {
            Self::Ancestor => base | DELETE_CHILD,
            Self::ProgramDir => base | DELETE_CHILD | WRITE_DATA | APPEND_DATA | GENERIC_WRITE,
            Self::Program => base | WRITE_DATA | APPEND_DATA | GENERIC_WRITE,
        }
    }
}

/// One access-allowed entry of an object's DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allow {
    /// Trustee SID (string form).
    pub sid: String,
    /// Access mask.
    pub mask: u32,
    /// The entry applies only to children.
    pub inherit_only: bool,
}

/// The security facts of one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Security {
    /// Owner SID.
    pub owner: String,
    /// Access-allowed entries; `None`: no DACL (everyone may do everything).
    pub allow: Option<Vec<Allow>>,
}

/// Why `security` lets someone other than an administrator change the object in `role`, if
/// it does. `CREATOR OWNER` and inherit-only entries say nothing about the object itself.
#[must_use]
pub fn offending(security: &Security, role: Role) -> Option<String> {
    let trusted = |sid: &str| ADMIN_SIDS.contains(&sid);
    if !trusted(&security.owner) {
        return Some(format!(
            "its owner {} is not an administrator",
            security.owner
        ));
    }
    let Some(allow) = &security.allow else {
        return Some("it has no access-control list (everyone may change it)".to_owned());
    };
    allow
        .iter()
        .filter(|a| !a.inherit_only && a.sid != "S-1-3-0" && !trusted(&a.sid))
        .find(|a| a.mask & role.dangerous() != 0)
        .map(|a| format!("{} may change it", a.sid))
}

/// The message the apps show when they refuse to elevate.
pub const NOT_INSTALLED: &str = "Administrator actions are available only for an installed \
OpenAV (C:\\Program Files\\OpenAV)";

/// The path is absolute and has no `.` or `..` component, so its lexical parents are the
/// folders the system walks (audit M-1, D-328).
#[must_use]
pub fn plain_absolute(path: &std::path::Path) -> bool {
    use std::path::Component;
    path.is_absolute()
        && path
            .components()
            .all(|c| !matches!(c, Component::CurDir | Component::ParentDir))
}

/// Checks `program` and every directory above it (D-327): none may be a reparse point
/// (junction, symbolic link: the ACL read would follow it, D-328), and each must be owned and
/// changeable by administrators alone. Once that holds, no user can replace a component
/// between the check and the start.
///
/// # Errors
/// [`NOT_INSTALLED`] with the reason, or why the security could not be read.
#[cfg(windows)]
pub fn check_elevation_target(program: &std::path::Path) -> Result<(), String> {
    if !plain_absolute(program) {
        return Err(format!(
            "{NOT_INSTALLED}: {} is not a plain absolute path",
            program.display()
        ));
    }
    let dir = program
        .parent()
        .ok_or_else(|| format!("{NOT_INSTALLED}: {} has no folder", program.display()))?;
    let mut objects = vec![
        (program.to_path_buf(), Role::Program),
        (dir.to_path_buf(), Role::ProgramDir),
    ];
    objects.extend(
        dir.ancestors()
            .skip(1)
            .filter(|a| !a.as_os_str().is_empty())
            .map(|a| (a.to_path_buf(), Role::Ancestor)),
    );
    for (path, role) in objects {
        use std::os::windows::fs::MetadataExt;
        /// `FILE_ATTRIBUTE_REPARSE_POINT`.
        const REPARSE_POINT: u32 = 0x400;
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("{NOT_INSTALLED}: {}: {e}", path.display()))?;
        if meta.file_attributes() & REPARSE_POINT != 0 {
            return Err(format!(
                "{NOT_INSTALLED}: {} is a junction or link",
                path.display()
            ));
        }
        let security = imp::security_of(&path)?;
        if let Some(why) = offending(&security, role) {
            return Err(format!("{NOT_INSTALLED}: {}: {why}", path.display()));
        }
    }
    Ok(())
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };

    use super::{Allow, Security};

    fn sid_text(sid: PSID) -> Result<String, String> {
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid SID inside a descriptor the caller keeps alive; `text`
        // receives a LocalAlloc'd, NUL-terminated string freed below.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
            return Err("a SID could not be read".to_owned());
        }
        let mut len = 0usize;
        // SAFETY: NUL-terminated; bounded at 256 units (SID strings are short).
        while len < 256 && unsafe { *text.add(len) } != 0 {
            len = len.saturating_add(1);
        }
        // SAFETY: `len` units were just read as initialised.
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc; freed once.
        unsafe { LocalFree(text.cast()) };
        Ok(s)
    }

    /// Owner and access-allowed entries of the file or directory `path`.
    pub(super) fn security_of(path: &Path) -> Result<Security, String> {
        /// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_ALLOWED_CALLBACK_ACE_TYPE`.
        const ALLOW_TYPES: [u8; 2] = [0, 9];
        const INHERIT_ONLY_ACE: u8 = 0x08;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; group and SACL are not requested; the out-pointers
        // are valid; `owner` and `dacl` point into `sd`.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return Err(format!(
                "{}: its security cannot be read (error {status})",
                path.display()
            ));
        }
        let read = || -> Result<Security, String> {
            if owner.is_null() {
                return Err(format!("{}: no owner", path.display()));
            }
            let owner = sid_text(owner)?;
            if dacl.is_null() {
                return Ok(Security { owner, allow: None });
            }
            // SAFETY: `dacl` is a valid ACL inside the descriptor `sd`, which is alive.
            let count = u32::from(unsafe { (*dacl).AceCount });
            let mut allow = Vec::new();
            for i in 0..count {
                let mut ace: *mut c_void = std::ptr::null_mut();
                // SAFETY: `dacl` is valid and `i` below its entry count.
                if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
                    return Err("an access-control entry could not be read".to_owned());
                }
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                // SAFETY: every entry starts with an ACE_HEADER.
                let (kind, flags) = unsafe { ((*ace).Header.AceType, (*ace).Header.AceFlags) };
                if !ALLOW_TYPES.contains(&kind) {
                    continue;
                }
                // SAFETY: an entry of ALLOW_TYPES has the ACCESS_ALLOWED_ACE layout.
                let (mask, sid) =
                    unsafe { ((*ace).Mask, (&raw mut (*ace).SidStart).cast::<c_void>()) };
                allow.push(Allow {
                    sid: sid_text(sid)?,
                    mask,
                    inherit_only: flags & INHERIT_ONLY_ACE != 0,
                });
            }
            Ok(Security {
                owner,
                allow: Some(allow),
            })
        };
        let result = read();
        // SAFETY: allocated by GetNamedSecurityInfoW with LocalAlloc; freed once after the last
        // use of `owner` and `dacl`.
        unsafe { LocalFree(sd) };
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";
    const AUTH_USERS: &str = "S-1-5-11";
    const SOME_USER: &str = "S-1-5-21-1-2-3-1001";

    fn sec(owner: &str, allow: &[(&str, u32, bool)]) -> Security {
        Security {
            owner: owner.into(),
            allow: Some(
                allow
                    .iter()
                    .map(|(sid, mask, inherit_only)| Allow {
                        sid: (*sid).into(),
                        mask: *mask,
                        inherit_only: *inherit_only,
                    })
                    .collect(),
            ),
        }
    }

    /// `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` as Program Files grants Users.
    const READ_EXECUTE: u32 = 0x0012_00a9;
    /// Modify (`M`).
    const MODIFY: u32 = 0x0013_01bf;

    #[test]
    fn program_files_is_trusted() {
        let pf = sec(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            &[
                ("S-1-5-18", 0x001f_01ff, false),
                ("S-1-5-32-544", 0x001f_01ff, false),
                (USERS, READ_EXECUTE, false),
                ("S-1-3-0", GENERIC_ALL, true),
            ],
        );
        for role in [Role::Ancestor, Role::ProgramDir, Role::Program] {
            assert_eq!(offending(&pf, role), None, "{role:?}");
        }
    }

    #[test]
    fn user_writable_places_are_refused() {
        // A folder under the user's profile: owned by the user.
        let profile = sec(SOME_USER, &[(SOME_USER, 0x001f_01ff, false)]);
        assert!(
            offending(&profile, Role::ProgramDir)
                .unwrap()
                .contains("owner")
        );
        // C:\ lets Authenticated Users add folders, but not rename or delete what is in them:
        // fine as an ancestor, not as the program's own folder.
        let root = sec(
            "S-1-5-18",
            &[
                (AUTH_USERS, APPEND_DATA, false),
                (USERS, READ_EXECUTE, false),
            ],
        );
        assert_eq!(offending(&root, Role::Ancestor), None);
        assert!(
            offending(&root, Role::ProgramDir)
                .unwrap()
                .contains(AUTH_USERS)
        );
        // Users may modify the program.
        let exe = sec("S-1-5-32-544", &[(USERS, MODIFY, false)]);
        assert!(offending(&exe, Role::Program).unwrap().contains(USERS));
        // No DACL at all.
        let open = Security {
            owner: "S-1-5-32-544".into(),
            allow: None,
        };
        assert!(offending(&open, Role::Program).is_some());
        // An inherit-only grant says nothing about the object itself.
        let inherit = sec("S-1-5-32-544", &[(USERS, MODIFY, true)]);
        assert_eq!(offending(&inherit, Role::ProgramDir), None);
    }

    #[test]
    fn only_plain_absolute_paths_are_walked() {
        let p = std::path::Path::new;
        if cfg!(windows) {
            assert!(plain_absolute(p("C:\\Program Files\\OpenAV\\av-cli.exe")));
            assert!(!plain_absolute(p(
                "C:\\x\\..\\Program Files\\OpenAV\\av-cli.exe"
            )));
            assert!(!plain_absolute(p("av-cli.exe")));
        } else {
            assert!(plain_absolute(p("/opt/openav/av-cli")));
            assert!(!plain_absolute(p("/tmp/../opt/openav/av-cli")));
            assert!(!plain_absolute(p("av-cli")));
        }
    }

    /// On real objects (Windows CI): a Windows program is a valid elevation target, a copy in
    /// the user's temporary folder is not, and neither is the program reached through a
    /// junction (audit M-1).
    #[cfg(windows)]
    #[test]
    fn real_acls_decide_the_elevation_target() {
        let windows = std::path::PathBuf::from(
            std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
        );
        check_elevation_target(&windows.join("System32").join("cmd.exe")).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let copy = tmp.path().join("av-cli.exe");
        std::fs::write(&copy, b"not a program").unwrap();
        let e = check_elevation_target(&copy).unwrap_err();
        assert!(e.starts_with(NOT_INSTALLED), "{e}");
        let link = tmp.path().join("system");
        let out = std::process::Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(windows.join("System32"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let e = check_elevation_target(&link.join("cmd.exe")).unwrap_err();
        assert!(e.starts_with(NOT_INSTALLED), "{e}");
    }
}
