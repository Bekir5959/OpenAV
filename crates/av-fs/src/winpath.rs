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
