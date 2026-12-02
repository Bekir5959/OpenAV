// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Pure helpers for Windows path strings (UTF-16). No OS calls, so they are unit-tested on every
//! platform even though only the Windows implementation uses them.

const BACKSLASH: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Lowercases UTF-16 text; unpaired surrogates are kept as they are.
fn lowercase(p: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(p.len());
    let mut buf = [0u16; 2];
    for unit in char::decode_utf16(p.iter().copied()) {
        match unit {
            Ok(c) => {
                for lc in c.to_lowercase() {
                    out.extend_from_slice(lc.encode_utf16(&mut buf));
                }
            }
            Err(e) => out.push(e.unpaired_surrogate()),
        }
    }
    out
}

fn starts_with_ignore_case(p: &[u16], prefix: &str) -> bool {
    let prefix = wide(prefix);
    p.get(..prefix.len())
        .is_some_and(|head| lowercase(head) == lowercase(&prefix))
}

/// Converts an absolute path (as produced by `GetFullPathNameW`) to its verbatim `\\?\` form,
/// which the Win32 layer passes to NT without stripping trailing dots/spaces or interpreting
/// DOS device names (MagicDot, T-16).
///
/// Returns `None` for paths that are not absolute, contain a NUL, or name the `\\.\` device
/// namespace.
pub(crate) fn to_verbatim(abs: &[u16]) -> Option<Vec<u16>> {
    if abs.contains(&0) {
        return None;
    }
    if abs.starts_with(&wide(r"\\?\")) {
        return Some(abs.to_vec());
    }
    let p: Vec<u16> = abs
        .iter()
        .map(|&u| if u == SLASH { BACKSLASH } else { u })
        .collect();
    if p.starts_with(&wide(r"\\.\")) || p.starts_with(&wide(r"\??\")) {
        return None;
    }
    if let Some(rest) = p.strip_prefix(wide(r"\\").as_slice()) {
        // UNC: \\server\share\... -> \\?\UNC\server\share\...
        if rest.is_empty() || rest.first() == Some(&BACKSLASH) {
            return None;
        }
        let mut out = wide(r"\\?\UNC\");
        out.extend_from_slice(rest);
        return Some(out);
    }
    // Drive-absolute: X:\...
    let is_letter = p
        .first()
        .and_then(|&u| u8::try_from(u).ok())
        .is_some_and(|b| b.is_ascii_alphabetic());
    if is_letter && p.get(1) == Some(&u16::from(b':')) && p.get(2) == Some(&BACKSLASH) {
        let mut out = wide(r"\\?\");
        out.extend_from_slice(&p);
        return Some(out);
    }
    None
}

/// Like [`to_verbatim`], but for paths whose components are exact on-disk names (a directory
/// listing or a change notification joined to an absolute directory): the result must name
/// exactly those components. Verbatim paths are not normalised by Win32, so a path that still
/// needs normalising — a `.` or `..` component, an empty component (doubled separator) — cannot
/// be converted and yields `None`. A single trailing separator is kept (`C:\` is a root).
///
/// The caller must not have passed the path through `GetFullPathNameW`
/// (`std::path::absolute`) after the names were joined: that call strips trailing dots and
/// spaces (T-68).
pub(crate) fn to_verbatim_exact(abs: &[u16]) -> Option<Vec<u16>> {
    if abs.starts_with(&wide(r"\\?\")) {
        return (!abs.contains(&0)).then(|| abs.to_vec());
    }
    let out = to_verbatim(abs)?;
    let dot = u16::from(b'.');
    let mut components = out.get(4..)?.split(|&u| u == BACKSLASH).peekable();
    while let Some(component) = components.next() {
        let last = components.peek().is_none();
        let relative = component == [dot] || component == [dot, dot];
        if relative || (component.is_empty() && !last) {
            return None;
        }
    }
    Some(out)
}

/// Removes the verbatim prefix for display: `\\?\C:\a` → `C:\a`, `\\?\UNC\srv\share\a` →
/// `\\srv\share\a`. Everything else (including `\\?\Volume{guid}\…`, which has no shorter
/// form) is returned unchanged. For reports only: the result may not name the same file when
/// it is passed back to a Win32 API (trailing dots and spaces).
pub(crate) fn strip_verbatim(p: &str) -> String {
    let Some(rest) = p.strip_prefix(r"\\?\") else {
        return p.to_string();
    };
    if let Some(unc) = rest
        .get(..4)
        .filter(|head| head.eq_ignore_ascii_case(r"UNC\"))
        .and_then(|_| rest.get(4..))
    {
        return format!(r"\\{unc}");
    }
    let mut chars = rest.chars();
    let drive = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && matches!(chars.next(), Some('\\') | None);
    if drive {
        rest.to_string()
    } else {
        p.to_string()
    }
}

/// The NT object name inside a `\\?\GLOBALROOT\…` path (`\\?\GLOBALROOT\Device\X\a` →
/// `\Device\X\a`), or `None` for any other path. `GLOBALROOT` is the Win32 name of the root of
/// the NT object namespace; a path through it reaches a volume by its device name instead of a
/// drive letter (the form in which a kernel component names a file).
pub(crate) fn global_root_nt(p: &[u16]) -> Option<&[u16]> {
    const PREFIX: &str = r"\\?\GLOBALROOT\";
    if !starts_with_ignore_case(p, PREFIX) {
        return None;
    }
    // Keep the separator that starts the object name.
    p.get(PREFIX.len().checked_sub(1)?..)
}

/// The parent directory and the final component of a verbatim path (`None` for a root or a
/// path without a separator). Used to expand 8.3 names in the parent while keeping the final
/// component exactly as requested.
pub(crate) fn split_last(p: &[u16]) -> Option<(&[u16], &[u16])> {
    let at = p.iter().rposition(|&u| u == BACKSLASH)?;
    let (parent, name) = (p.get(..at)?, p.get(at.checked_add(1)?..)?);
    (!parent.is_empty() && !name.is_empty()).then_some((parent, name))
}

/// Canonical form for comparing two absolute paths: no verbatim prefix, backslashes only, no
/// trailing separator, lowercase.
pub(crate) fn normalize(p: &[u16]) -> Vec<u16> {
    let mut body: Vec<u16> = if starts_with_ignore_case(p, r"\\?\UNC\") {
        let mut v = wide(r"\\");
        v.extend_from_slice(p.get(8..).unwrap_or_default());
        v
    } else if p.starts_with(&wide(r"\\?\")) {
        p.get(4..).unwrap_or_default().to_vec()
    } else {
        p.to_vec()
    };
    for u in &mut body {
        if *u == SLASH {
            *u = BACKSLASH;
        }
    }
    while body.last() == Some(&BACKSLASH) {
        body.pop();
    }
    lowercase(&body)
}

/// Whether two absolute paths name the same location, ignoring case and the verbatim prefix.
pub(crate) fn same_path(a: &[u16], b: &[u16]) -> bool {
    normalize(a) == normalize(b)
}

/// Whether `path` is `root` itself or lies below it (whole components only).
pub(crate) fn is_under(path: &[u16], root: &[u16]) -> bool {
    let p = normalize(path);
    let r = normalize(root);
    if r.is_empty() {
        return false;
    }
    match p.strip_prefix(r.as_slice()) {
        Some(rest) => rest.is_empty() || rest.first() == Some(&BACKSLASH),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[u16]) -> String {
        String::from_utf16_lossy(v)
    }

    #[test]
    fn global_root_paths_give_their_nt_name() {
        let nt = |p: &str| global_root_nt(&wide(p)).map(s);
        assert_eq!(
            nt(r"\\?\GLOBALROOT\Device\HarddiskVolume4\Windows\a.exe").as_deref(),
            Some(r"\Device\HarddiskVolume4\Windows\a.exe")
        );
        assert_eq!(
            nt(r"\\?\globalroot\Device\X").as_deref(),
            Some(r"\Device\X")
        );
        for other in [
            r"\\?\C:\a",
            r"\\?\GLOBALROOT",
            r"\\?\GLOBALROOTS\Device\X",
            r"\\.\GLOBALROOT\Device\X",
            r"C:\GLOBALROOT\Device\X",
            r"\Device\X",
            "",
        ] {
            assert_eq!(nt(other), None, "{other}");
        }
        // The NT name compares like any other path: case and a trailing separator do not count,
        // another volume or directory does.
        let a = wide(r"\Device\HarddiskVolume4\Windows\System32");
        assert!(same_path(
            &a,
            &wide(r"\device\harddiskvolume4\WINDOWS\system32\")
        ));
        assert!(!same_path(
            &a,
            &wide(r"\Device\HarddiskVolume5\Windows\System32")
        ));
        assert!(!same_path(&a, &wide(r"\Device\HarddiskVolume4\Windows")));
    }

    #[test]
    fn verbatim_forms() {
        assert_eq!(s(&to_verbatim(&wide(r"C:\a\b")).unwrap()), r"\\?\C:\a\b");
        assert_eq!(s(&to_verbatim(&wide("C:/a/b")).unwrap()), r"\\?\C:\a\b");
        assert_eq!(
            s(&to_verbatim(&wide(r"\\srv\share\x")).unwrap()),
            r"\\?\UNC\srv\share\x"
        );
        assert_eq!(s(&to_verbatim(&wide(r"\\?\C:\a.")).unwrap()), r"\\?\C:\a.");
    }

    #[test]
    fn verbatim_rejects_relative_device_and_nul() {
        assert!(to_verbatim(&wide(r"a\b")).is_none());
        assert!(to_verbatim(&wide(r"\a\b")).is_none());
        assert!(to_verbatim(&wide(r"C:a")).is_none());
        assert!(to_verbatim(&wide(r"\\.\PhysicalDrive0")).is_none());
        assert!(to_verbatim(&wide(r"\??\C:\a")).is_none());
        assert!(to_verbatim(&wide(r"\\")).is_none());
        assert!(to_verbatim(&[u16::from(b'C'), u16::from(b':'), BACKSLASH, 0]).is_none());
        assert!(to_verbatim(&[]).is_none());
    }

    #[test]
    fn exact_verbatim_keeps_trailing_dots_and_spaces() {
        let exact = |p: &str| to_verbatim_exact(&wide(p)).map(|v| s(&v));
        assert_eq!(exact(r"C:\w\evil.exe.").unwrap(), r"\\?\C:\w\evil.exe.");
        assert_eq!(exact(r"C:\w\name ").unwrap(), r"\\?\C:\w\name ");
        assert_eq!(exact(r"C:\dir. \a..").unwrap(), r"\\?\C:\dir. \a..");
        // Names Win32 would turn into a DOS device or collapse are ordinary names here.
        assert_eq!(exact(r"C:\w\nul").unwrap(), r"\\?\C:\w\nul");
        assert_eq!(exact(r"C:\w\...").unwrap(), r"\\?\C:\w\...");
        assert_eq!(exact(r"E:\").unwrap(), r"\\?\E:\");
        assert_eq!(exact(r"C:\dir\").unwrap(), r"\\?\C:\dir\");
        assert_eq!(exact("C:/w/evil.exe.").unwrap(), r"\\?\C:\w\evil.exe.");
        assert_eq!(exact(r"\\srv\share\x.").unwrap(), r"\\?\UNC\srv\share\x.");
        // Already verbatim: unchanged, whatever it contains.
        assert_eq!(exact(r"\\?\C:\a\.\b.").unwrap(), r"\\?\C:\a\.\b.");
        assert_eq!(exact(r"\\?\Volume{0-1}\x ").unwrap(), r"\\?\Volume{0-1}\x ");
    }

    #[test]
    fn exact_verbatim_refuses_paths_that_need_normalising() {
        for bad in [
            r"C:\a\..\b",
            r"C:\a\.\b",
            r"C:\a\\b",
            r"C:\a\..",
            r"C:\.",
            r"a\b",
            r"\a",
            r"C:a",
            r"\\.\C:\a",
            "",
        ] {
            assert!(to_verbatim_exact(&wide(bad)).is_none(), "{bad}");
        }
        assert!(to_verbatim_exact(&[u16::from(b'C'), u16::from(b':'), BACKSLASH, 0]).is_none());
        let mut nul = wide(r"\\?\C:\a");
        nul.push(0);
        assert!(to_verbatim_exact(&nul).is_none());
    }

    #[test]
    fn strip_verbatim_for_display() {
        assert_eq!(strip_verbatim(r"\\?\C:\w\evil.exe."), r"C:\w\evil.exe.");
        assert_eq!(strip_verbatim(r"\\?\c:\"), r"c:\");
        assert_eq!(strip_verbatim(r"\\?\C:"), "C:");
        assert_eq!(strip_verbatim(r"\\?\UNC\srv\share\x "), r"\\srv\share\x ");
        assert_eq!(strip_verbatim(r"\\?\unc\srv\share"), r"\\srv\share");
        for same in [
            r"C:\a",
            r"\\srv\share\a",
            r"\\?\Volume{0-1}\a",
            r"\\?\GLOBALROOT\Device\x",
            r"\\?\C:evil",
            r"\\?\",
            r"\\?\UNC",
            "/tmp/a",
            "",
        ] {
            assert_eq!(strip_verbatim(same), same);
        }
    }

    #[test]
    fn split_last_component() {
        let split = |p: &str| split_last(&wide(p)).map(|(a, b)| (s(a), s(b)));
        assert_eq!(
            split(r"\\?\C:\w\evil.exe."),
            Some((r"\\?\C:\w".to_string(), "evil.exe.".to_string()))
        );
        assert_eq!(split(r"\\?\C:\"), None);
        assert_eq!(split("name"), None);
        assert_eq!(split(r"\name"), None);
        assert_eq!(split(""), None);
    }

    #[test]
    fn same_path_ignores_prefix_case_and_trailing_separator() {
        assert!(same_path(&wide(r"\\?\C:\Users\Me"), &wide(r"c:\users\me\")));
        assert!(same_path(
            &wide(r"\\?\UNC\Srv\Share\x"),
            &wide(r"\\srv\share\X")
        ));
        assert!(!same_path(&wide(r"C:\a\b"), &wide(r"C:\a\c")));
        // A junction resolves to a different final path: must not compare equal.
        assert!(!same_path(&wide(r"\\?\C:\Windows"), &wide(r"C:\temp\link")));
        // Trailing dots are significant in verbatim paths (MagicDot).
        assert!(!same_path(&wide(r"\\?\C:\a\f."), &wide(r"\\?\C:\a\f")));
    }

    #[test]
    fn is_under_matches_whole_components_only() {
        let win = wide(r"C:\Windows");
        assert!(is_under(&wide(r"\\?\C:\WINDOWS\System32\x.dll"), &win));
        assert!(is_under(&wide(r"c:\windows"), &win));
        assert!(!is_under(&wide(r"C:\WindowsOld\x"), &win));
        assert!(!is_under(&wide(r"D:\Windows\x"), &win));
        assert!(!is_under(&wide(r"C:\x"), &[]));
    }

    #[test]
    fn lowercase_keeps_unpaired_surrogates() {
        let odd = [0xD800u16, u16::from(b'A')];
        assert_eq!(lowercase(&odd), vec![0xD800u16, u16::from(b'a')]);
    }
}
