// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Verbatim (`\\?\`) paths for names that come from the file system (THREAT_MODEL T-68).
//!
//! Win32 normalises ordinary paths before they reach NT: trailing dots and spaces are removed,
//! `.`/`..` are resolved, DOS device names (`NUL`, `COM1`, …) are redirected. A file created
//! through a verbatim path can therefore carry a name — `evil.exe.`, `report.pdf ` — that no
//! ordinary path can express: `C:\w\evil.exe.` names `C:\w\evil.exe` or nothing at all. A scanner
//! that builds ordinary paths from directory listings or change notifications scans the wrong
//! file or none.
//!
//! The rule for callers:
//!
//! * a path **typed by the user** is resolved once with Win32 semantics and converted
//!   ([`verbatim_path`]);
//! * names **reported by the file system** are then only ever joined to an already verbatim
//!   directory, or converted without normalisation ([`verbatim_exact`]);
//! * reports show the readable form ([`display_path`]).
//!
//! Off Windows the three functions change nothing.

use std::path::{Path, PathBuf};

/// Converts an absolute path whose components are exact on-disk names to its verbatim form
/// **without normalising it**: `C:\w\evil.exe.` becomes `\\?\C:\w\evil.exe.`, `\\srv\share\a`
/// becomes `\\?\UNC\srv\share\a`, `/` becomes `\`. Trailing dots and spaces are kept.
///
/// The path is returned unchanged when it is already verbatim, or when it cannot be expressed
/// verbatim as it stands: relative or drive-relative paths, the `\\.\` device namespace, paths
/// with `.`/`..` or empty components, paths containing NUL.
///
/// Off Windows: returns the path unchanged.
#[must_use]
pub fn verbatim_exact(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if let Some(verbatim) = crate::winpath::to_verbatim_exact(&wide) {
            return PathBuf::from(OsString::from_wide(&verbatim));
        }
    }
    path.to_path_buf()
}

/// Converts a path **as a user would type it** to its verbatim form: it is first made absolute
/// with Win32 semantics (`std::path::absolute`: relative to the current directory, `.`/`..`
/// resolved, trailing dots and spaces of the typed name removed — a path that is already
/// verbatim is left alone) and then converted like [`verbatim_exact`]. Everything found below
/// the result by listing directories keeps its exact name.
///
/// Never use this on a path that already contains names reported by the file system: the
/// normalisation would strip their trailing dots and spaces.
///
/// The path is returned unchanged if it cannot be made absolute or converted. Off Windows:
/// returns the path unchanged (it is not made absolute).
#[must_use]
pub fn verbatim_path(path: &Path) -> PathBuf {
    if cfg!(windows) {
        std::path::absolute(path).map_or_else(|_| path.to_path_buf(), |abs| verbatim_exact(&abs))
    } else {
        path.to_path_buf()
    }
}

/// The path as shown in reports: on Windows without the verbatim prefix (`\\?\C:\a` → `C:\a`,
/// `\\?\UNC\srv\share\a` → `\\srv\share\a`; other verbatim forms are shown as they are).
/// Non-Unicode names are shown lossily. For display only — do not open the result.
///
/// Off Windows: `path.display()`.
#[must_use]
pub fn display_path(path: &Path) -> String {
    let shown = path.display().to_string();
    #[cfg(windows)]
    let shown = crate::winpath::strip_verbatim(&shown);
    shown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn nothing_changes_off_windows() {
        for p in ["rel/a.", "/abs/name ", r"C:\w\evil.exe.", r"\\?\C:\a"] {
            let p = Path::new(p);
            assert_eq!(verbatim_exact(p), p);
            assert_eq!(verbatim_path(p), p);
            assert_eq!(display_path(p), p.display().to_string());
        }
    }

    #[cfg(windows)]
    #[test]
    fn exact_conversion_keeps_the_name_and_user_conversion_normalises() {
        assert_eq!(
            verbatim_exact(Path::new(r"C:\w\evil.exe.")),
            Path::new(r"\\?\C:\w\evil.exe.")
        );
        assert_eq!(
            verbatim_exact(Path::new(r"C:\w\name ")),
            Path::new(r"\\?\C:\w\name ")
        );
        // Not convertible as it stands: returned unchanged.
        assert_eq!(
            verbatim_exact(Path::new(r"C:\w\..\x")),
            Path::new(r"C:\w\..\x")
        );
        assert_eq!(verbatim_exact(Path::new(r"rel\x.")), Path::new(r"rel\x."));
        // A typed path has Win32 semantics: the trailing dot is not part of the name.
        assert_eq!(
            verbatim_path(Path::new(r"C:\w\sub\..\typed.exe.")),
            Path::new(r"\\?\C:\w\typed.exe")
        );
        // ... unless it is typed verbatim.
        assert_eq!(
            verbatim_path(Path::new(r"\\?\C:\w\evil.exe.")),
            Path::new(r"\\?\C:\w\evil.exe.")
        );
        let relative = verbatim_path(Path::new("some-dir"));
        assert!(relative.as_os_str().to_string_lossy().starts_with(r"\\?\"));
        assert_eq!(relative.file_name(), Some(std::ffi::OsStr::new("some-dir")));
        assert_eq!(
            display_path(Path::new(r"\\?\C:\w\evil.exe.")),
            r"C:\w\evil.exe."
        );
    }

    /// The reason this module exists: a name ending in a dot or a space is reachable only through
    /// a verbatim path, and joining the listed name to a verbatim directory reaches it.
    #[cfg(windows)]
    #[test]
    fn listed_names_with_trailing_dot_or_space_open_the_exact_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = verbatim_path(tmp.path());
        std::fs::write(root.join("evil.exe"), b"plain").unwrap();
        std::fs::write(root.join("evil.exe."), b"dot").unwrap();
        std::fs::write(root.join("name "), b"space").unwrap();

        let mut seen = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            // The listed path is verbatim (it was joined to a verbatim directory) and stays
            // exact through `verbatim_exact`.
            assert_eq!(verbatim_exact(&path), path);
            let opened = crate::open_file_no_follow(&path, false).unwrap();
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut opened.file(), &mut data).unwrap();
            seen.insert(name, data);
        }
        let expected: std::collections::BTreeMap<String, Vec<u8>> = [
            ("evil.exe", "plain"),
            ("evil.exe.", "dot"),
            ("name ", "space"),
        ]
        .into_iter()
        .map(|(n, d)| (n.to_string(), d.as_bytes().to_vec()))
        .collect();
        assert_eq!(seen, expected);

        // The ordinary spelling of the same name reaches the *other* file: exactly the confusion
        // this module prevents.
        let plain_root = std::path::absolute(tmp.path()).unwrap();
        assert_eq!(
            std::fs::read(plain_root.join("evil.exe.")).unwrap(),
            b"plain"
        );
        // An exact conversion of the joined ordinary path reaches the right one.
        assert_eq!(
            std::fs::read(verbatim_exact(&plain_root.join("evil.exe."))).unwrap(),
            b"dot"
        );
    }
}
