// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! File name tricks: RTLO/bidi control characters, double extensions, padded extensions, system
//! process names in the wrong directory, homoglyph/look-alike names.
//!
//! CONTRACT (Phase 1, frozen): the signature of `check_name` does not change. Signal ID prefix:
//! `NAME-`. Parser of untrusted input: covered by the `names_check` fuzz target.
//!
//! | ID | Score | ATT&CK | Meaning |
//! |---|---|---|---|
//! | [`BIDI_CONTROL_ID`] | 35 | T1036.002 | bidirectional control character in the name |
//! | [`DOUBLE_EXT_ID`] | 25 | T1036.007 | document-like extension followed by an executable one |
//! | [`PADDED_EXT_ID`] | 25 | T1036.007 | ≥ 3 spaces/dots hide the final executable extension |
//! | [`SYSTEM_MASQUERADE_ID`] | 30 | T1036.005 | Windows process name outside the system directories |
//! | [`LOOKALIKE_ID`] | 25 | T1036.005 | near miss of a Windows process name |
//!
//! All signals are `Suspicious`; the `Name` source cap (35) keeps any combination of them below
//! the `Suspicious` verdict threshold without corroboration from another layer.

use av_core::{Signal, SignalSource};

/// Bidirectional control character (RTLO & co.) in the name.
pub const BIDI_CONTROL_ID: &str = "NAME-BIDI-CONTROL";
/// Document-like extension followed by an executable/script extension.
pub const DOUBLE_EXT_ID: &str = "NAME-DOUBLE-EXT";
/// Run of spaces/dots before the final executable extension.
pub const PADDED_EXT_ID: &str = "NAME-PADDED-EXT";
/// Well-known Windows process name outside the Windows system directories.
pub const SYSTEM_MASQUERADE_ID: &str = "NAME-SYSTEM-MASQUERADE";
/// Near miss (one edit or homoglyphs) of a well-known Windows process name.
pub const LOOKALIKE_ID: &str = "NAME-LOOKALIKE";

/// Extensions Windows executes or interprets on double click.
const EXECUTABLE_EXTS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta",
    "lnk", "msi", "dll", "cpl", "jar",
];

/// Extensions a user expects to be passive content.
const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt", "txt", "csv", "jpg", "jpeg",
    "png", "gif", "bmp", "mp3", "mp4", "avi", "mov", "wav",
];

/// Extensions under which a process image is started directly (look-alike check).
const PROCESS_EXTS: &[&str] = &["exe", "scr", "com", "pif"];

/// Windows process image names (without `.exe`) that live in the system directories.
const SYSTEM_PROCESSES: &[&str] = &[
    "svchost",
    "lsass",
    "csrss",
    "winlogon",
    "services",
    "smss",
    "explorer",
    "rundll32",
    "wininit",
    "spoolsv",
    "taskhost",
    "taskhostw",
    "taskhostex",
    "dllhost",
    "conhost",
    "lsm",
    "dwm",
    "ctfmon",
    "userinit",
    "regsvr32",
    "sihost",
    "fontdrvhost",
    "runtimebroker",
    "wmiprvse",
    "msiexec",
    "mshta",
    "wscript",
    "cscript",
    "werfault",
    "audiodg",
    "logonui",
    "taskmgr",
];

/// Ordinary names that are one edit away from a system process name.
const LOOKALIKE_EXCEPTIONS: &[&str] = &["service", "explore", "jscript"];

/// System process names shorter than this are only matched through homoglyphs: one arbitrary
/// edit of a 3–4 letter name (`dwm`, `lsm`, `smss`) hits too many ordinary names.
const MIN_EDIT_DISTANCE_LEN: usize = 5;

/// Minimum run of padding characters for [`PADDED_EXT_ID`].
const MIN_PADDING: usize = 3;

/// Directories directly under the Windows directory that legitimately hold system binaries
/// (`servicing` holds component-store copies used by updates).
const TRUSTED_WINDOWS_SUBDIRS: &[&str] =
    &["system32", "syswow64", "sysnative", "winsxs", "servicing"];

/// Roots of previous/staged Windows installations; a full Windows tree is expected below them.
const STAGED_WINDOWS_ROOTS: &[&str] = &["windows.old", "$windows.~bt", "$windows.~ws"];

/// `name`: the file name (not a path); `parent_dir`: the parent directory (if known; `None`
/// inside archives).
///
/// Returns zero or more `Suspicious` `NAME-*` signals (see the module table); ordinary names
/// give an empty list. Matching is case-insensitive. If `name` contains path separators only
/// its last component is examined. Never panics on any input.
///
/// [`SYSTEM_MASQUERADE_ID`] needs a non-empty `parent_dir`. Windows-style parents (drive letter,
/// `\\?\`, `\Device\…`, `\SystemRoot`, UNC) must be exactly the Windows directory tree at the
/// volume root; for POSIX-style or relative parents (mounted images, Wine prefixes) any
/// `…/Windows/System32`-like pair of components is accepted.
#[must_use]
pub fn check_name(name: &str, parent_dir: Option<&str>) -> Vec<Signal> {
    let mut signals = Vec::new();
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);

    if file.chars().any(is_bidi_control) {
        signals.push(
            Signal::suspicious(
                SignalSource::Name,
                90,
                35,
                BIDI_CONTROL_ID,
                "file name contains a bidirectional control character (right-to-left override trick)",
            )
            .with_attack(["T1036.002"]),
        );
    }

    // Windows ignores trailing dots and spaces.
    let trimmed = file.trim_end_matches(['.', ' ']);
    let Some((stem, ext)) = trimmed.rsplit_once('.') else {
        return signals;
    };
    let ext = ext.trim().to_lowercase();
    if stem.is_empty() || !EXECUTABLE_EXTS.contains(&ext.as_str()) {
        return signals;
    }

    let unpadded = stem.trim_end_matches(is_padding);
    let padding = stem
        .chars()
        .count()
        .saturating_sub(unpadded.chars().count());
    if padding >= MIN_PADDING && !unpadded.is_empty() {
        signals.push(
            Signal::suspicious(
                SignalSource::Name,
                80,
                25,
                PADDED_EXT_ID,
                format!("{padding} spaces/dots hide the real extension .{ext}"),
            )
            .with_attack(["T1036.007"]),
        );
    }

    if let Some((base, inner)) = unpadded.rsplit_once('.') {
        let inner = inner.trim().to_lowercase();
        if !base.is_empty() && DOCUMENT_EXTS.contains(&inner.as_str()) {
            signals.push(
                Signal::suspicious(
                    SignalSource::Name,
                    85,
                    25,
                    DOUBLE_EXT_ID,
                    format!("double extension: looks like .{inner} but is .{ext}"),
                )
                .with_attack(["T1036.007"]),
            );
        }
    }

    let stem_lower = stem.to_lowercase();
    if SYSTEM_PROCESSES.contains(&stem_lower.as_str()) {
        if ext == "exe"
            && let Some(dir) = parent_dir
            && in_system_dir(dir, stem_lower == "explorer") == Some(false)
        {
            signals.push(
                Signal::suspicious(
                    SignalSource::Name,
                    75,
                    30,
                    SYSTEM_MASQUERADE_ID,
                    format!("Windows process name {stem_lower}.exe outside the Windows system directories"),
                )
                .with_attack(["T1036.005"]),
            );
        }
    } else if PROCESS_EXTS.contains(&ext.as_str())
        && let Some(target) = lookalike_of(&stem_lower)
    {
        signals.push(
            Signal::suspicious(
                SignalSource::Name,
                70,
                25,
                LOOKALIKE_ID,
                format!("file name imitates the Windows process name {target}.exe"),
            )
            .with_attack(["T1036.005"]),
        );
    }

    signals
}

/// LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI, LRM/RLM.
const fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
}

/// Characters used to push an extension out of view: dots, any whitespace, zero-width
/// characters and the braille blank.
fn is_padding(c: char) -> bool {
    c == '.' || c.is_whitespace() || matches!(c, '\u{200B}'..='\u{200D}' | '\u{2800}' | '\u{FEFF}')
}

/// Is `parent` one of the directories system binaries live in? `None` when the path is empty
/// (unknown). `allow_windows_dir`: the Windows directory itself is also fine (`explorer.exe`).
fn in_system_dir(parent: &str, allow_windows_dir: bool) -> Option<bool> {
    let lower = parent.to_lowercase();
    let posix = lower.starts_with('/') && !lower.starts_with("//");
    let path = lower.replace('/', "\\");
    let (path, device_prefix) = ["\\\\?\\", "\\\\.\\", "\\??\\"]
        .iter()
        .find_map(|p| path.strip_prefix(p))
        .map_or((path.as_str(), false), |rest| (rest, true));
    let unc = if device_prefix {
        path.starts_with("unc\\")
    } else {
        path.starts_with("\\\\")
    };
    let mut comps: Vec<&str> = path.split('\\').filter(|c| !c.is_empty()).collect();
    if device_prefix && unc {
        comps.drain(..1);
    }
    if comps.first() == Some(&"globalroot") {
        comps.drain(..1);
    }
    let first = *comps.first()?;

    let trusted_tail = |tail: &[&str]| match tail.first() {
        Some(dir) => TRUSTED_WINDOWS_SUBDIRS.contains(dir),
        None => allow_windows_dir,
    };
    // A Windows tree anywhere in the path (non-Windows hosts, relative paths, staged installs).
    let lenient = |comps: &[&str]| {
        comps
            .iter()
            .enumerate()
            .filter(|(_, c)| **c == "windows")
            .any(|(i, _)| comps.get(i.saturating_add(1)..).is_some_and(trusted_tail))
    };
    // A Windows tree exactly at the volume root.
    let strict = |rest: &[&str]| match rest.split_first() {
        Some((&"windows", tail)) => trusted_tail(tail),
        Some((root, tail)) if STAGED_WINDOWS_ROOTS.contains(root) => lenient(tail),
        _ => false,
    };

    let is_drive = first.len() == 2
        && first.ends_with(':')
        && first
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic());
    let result = if posix {
        lenient(&comps)
    } else if unc {
        // \\server\share\…
        strict(comps.get(2..).unwrap_or_default())
    } else if is_drive || first.starts_with("volume{") {
        strict(comps.get(1..).unwrap_or_default())
    } else if first == "device" {
        // \Device\HarddiskVolumeN\…
        strict(comps.get(2..).unwrap_or_default())
    } else if first == "systemroot" {
        trusted_tail(comps.get(1..).unwrap_or_default())
    } else {
        lenient(&comps)
    };
    Some(result)
}

/// The system process name that `stem` (lower-case, not itself a system name) imitates.
fn lookalike_of(stem: &str) -> Option<&'static str> {
    if LOOKALIKE_EXCEPTIONS.contains(&stem) {
        return None;
    }
    let stem_chars: Vec<char> = stem.chars().collect();
    // Longest plausible target is 13 characters; skip long names early.
    if stem_chars.len() > 32 {
        return None;
    }
    let stem_skeleton = skeleton(stem);
    SYSTEM_PROCESSES.iter().copied().find(|target| {
        if stem_skeleton == skeleton(target) {
            return true;
        }
        let target_chars: Vec<char> = target.chars().collect();
        target_chars.len() >= MIN_EDIT_DISTANCE_LEN && one_edit_apart(&stem_chars, &target_chars)
    })
}

/// Maps visually confusable characters to one representative, so that `svch0st`, `1sass`,
/// `Isass` (capital i) and Cyrillic look-alikes compare equal to the real name.
fn skeleton(s: &str) -> String {
    let mapped: String = s
        .chars()
        .map(|c| match c {
            '0' | 'о' | 'ο' | '०' => 'o',
            '1' | 'i' | '|' | '!' | 'і' | 'ı' | 'ӏ' => 'l',
            '3' | 'е' | 'є' => 'e',
            '5' | '$' | 'ѕ' => 's',
            '@' | 'а' | 'α' => 'a',
            'с' | 'ϲ' => 'c',
            'р' | 'ρ' => 'p',
            'х' | 'χ' => 'x',
            'у' => 'y',
            'ԁ' => 'd',
            'һ' => 'h',
            'ո' => 'n',
            'ν' => 'v',
            'ɡ' => 'g',
            'ԝ' | 'ω' => 'w',
            'м' => 'm',
            'т' => 't',
            // Full-width Latin letters.
            'ａ'..='ｚ' => char::from_u32((c as u32).saturating_sub(0xFF41 - 0x61)).unwrap_or(c),
            other => other,
        })
        .collect();
    mapped.replace("vv", "w").replace("rn", "m")
}

/// Exactly one substitution, insertion, deletion or adjacent transposition apart
/// (Damerau–Levenshtein distance 1).
fn one_edit_apart(a: &[char], b: &[char]) -> bool {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (Some(a_rest), Some(b_rest)) = (a.get(prefix..), b.get(prefix..)) else {
        return false;
    };
    let suffix = a_rest
        .iter()
        .rev()
        .zip(b_rest.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let a_mid = a_rest
        .get(..a_rest.len().saturating_sub(suffix))
        .unwrap_or_default();
    let b_mid = b_rest
        .get(..b_rest.len().saturating_sub(suffix))
        .unwrap_or_default();
    match (a_mid, b_mid) {
        ([_], [_] | []) | ([], [_]) => true,
        ([a1, a2], [b1, b2]) => a1 == b2 && a2 == b1,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use av_core::{Direction, Policy, Verdict, decide};

    use super::*;

    fn ids(name: &str, parent: Option<&str>) -> Vec<String> {
        let mut ids: Vec<String> = check_name(name, parent).into_iter().map(|s| s.id).collect();
        ids.sort();
        ids
    }

    #[test]
    fn positives() {
        let cases: &[(&str, Option<&str>, &[&str])] = &[
            // bidi controls
            ("invoice\u{202E}fdp.exe", None, &[BIDI_CONTROL_ID]),
            ("ann\u{202E}exe.pdf", None, &[BIDI_CONTROL_ID]),
            ("a\u{202A}b.txt", None, &[BIDI_CONTROL_ID]),
            ("a\u{2066}b", None, &[BIDI_CONTROL_ID]),
            ("a\u{2069}b.doc", None, &[BIDI_CONTROL_ID]),
            ("a\u{200E}b.doc", None, &[BIDI_CONTROL_ID]),
            ("\u{200F}", None, &[BIDI_CONTROL_ID]),
            // double extension
            ("invoice.pdf.exe", None, &[DOUBLE_EXT_ID]),
            ("Invoice.PDF.EXE", None, &[DOUBLE_EXT_ID]),
            ("photo.jpg.scr", None, &[DOUBLE_EXT_ID]),
            ("cv.docx.js", None, &[DOUBLE_EXT_ID]),
            ("scan.png.lnk", None, &[DOUBLE_EXT_ID]),
            ("readme.txt.vbs", None, &[DOUBLE_EXT_ID]),
            ("song.mp3.hta", None, &[DOUBLE_EXT_ID]),
            ("invoice.pdf.exe.", None, &[DOUBLE_EXT_ID]),
            ("invoice.pdf .exe", None, &[DOUBLE_EXT_ID]),
            ("some\\dir\\invoice.pdf.exe", None, &[DOUBLE_EXT_ID]),
            // padded extension
            ("report      .exe", None, &[PADDED_EXT_ID]),
            ("report....exe", None, &[PADDED_EXT_ID]),
            ("report . . .scr", None, &[PADDED_EXT_ID]),
            ("report\u{a0}\u{a0}\u{a0}.bat", None, &[PADDED_EXT_ID]),
            (
                "invoice.pdf                    .exe",
                None,
                &[DOUBLE_EXT_ID, PADDED_EXT_ID],
            ),
            // system process outside the system directories
            (
                "svchost.exe",
                Some("C:\\Users\\bob\\AppData\\Local\\Temp"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            (
                "SVCHOST.EXE",
                Some("c:/programdata"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            ("lsass.exe", Some("C:\\Windows"), &[SYSTEM_MASQUERADE_ID]),
            (
                "csrss.exe",
                Some("C:\\Windows\\Temp"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            (
                "winlogon.exe",
                Some("\\\\?\\C:\\Users\\Public"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            ("services.exe", Some("D:\\"), &[SYSTEM_MASQUERADE_ID]),
            (
                "smss.exe",
                Some("C:\\Users\\bob\\Windows\\System32"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            (
                "explorer.exe",
                Some("C:\\Users\\bob"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            (
                "rundll32.exe",
                Some("C:\\System32"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            (
                "svchost.exe",
                Some("\\Device\\HarddiskVolume3\\Temp"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            (
                "svchost.exe",
                Some("\\\\server\\share\\tools"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            (
                "svchost.exe",
                Some("/home/user/Downloads"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            ("svchost.exe", Some("Downloads"), &[SYSTEM_MASQUERADE_ID]),
            (
                "svchost.exe",
                Some("C:\\Windows\\System32x"),
                &[SYSTEM_MASQUERADE_ID],
            ),
            // look-alikes
            ("svch0st.exe", None, &[LOOKALIKE_ID]),
            ("1sass.exe", None, &[LOOKALIKE_ID]),
            ("Isass.exe", None, &[LOOKALIKE_ID]),
            ("lsasss.exe", None, &[LOOKALIKE_ID]),
            ("scvhost.exe", None, &[LOOKALIKE_ID]),
            ("svhost.exe", Some("C:\\Windows\\System32"), &[LOOKALIKE_ID]),
            ("svchosts.exe", None, &[LOOKALIKE_ID]),
            ("exp1orer.exe", None, &[LOOKALIKE_ID]),
            ("rundII32.exe", None, &[LOOKALIKE_ID]),
            ("w1nlogon.scr", None, &[LOOKALIKE_ID]),
            ("csrsss.exe", None, &[LOOKALIKE_ID]),
            ("sm5s.exe", None, &[LOOKALIKE_ID]),
            ("svсhost.exe", None, &[LOOKALIKE_ID]), // Cyrillic "с"
            ("winIogon.exe", None, &[LOOKALIKE_ID]),
            // The stem is "svch0st.pdf": only the double extension is reported.
            ("svch0st.pdf.exe", None, &[DOUBLE_EXT_ID]),
        ];
        for (name, parent, expected) in cases {
            assert_eq!(
                ids(name, *parent),
                *expected,
                "name {name:?} parent {parent:?}"
            );
        }
    }

    #[test]
    fn negatives() {
        let cases: &[(&str, Option<&str>)] = &[
            ("report.final.pdf", None),
            ("svchost.exe", Some("C:\\Windows\\System32")),
            ("svchost.exe", Some("C:\\Windows\\System32\\")),
            ("SvcHost.exe", Some("c:\\windows\\SYSTEM32")),
            ("svchost.exe", Some("C:/Windows/SysWOW64")),
            ("svchost.exe", Some("\\\\?\\C:\\Windows\\System32")),
            ("svchost.exe", Some("\\??\\C:\\Windows\\System32")),
            (
                "svchost.exe",
                Some("\\\\?\\Volume{4c1b02c1-d990-11dc-99ae-806e6f6e6963}\\Windows\\System32"),
            ),
            (
                "svchost.exe",
                Some("\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\System32"),
            ),
            (
                "svchost.exe",
                Some("\\Device\\HarddiskVolume3\\Windows\\System32"),
            ),
            ("svchost.exe", Some("\\SystemRoot\\System32")),
            ("svchost.exe", Some("\\\\server\\c$\\Windows\\System32")),
            (
                "svchost.exe",
                Some("\\\\?\\UNC\\server\\c$\\Windows\\System32"),
            ),
            (
                "svchost.exe",
                Some(
                    "C:\\Windows\\WinSxS\\amd64_microsoft-windows-services-svchost_31bf3856ad364e35_10.0.19041.1_none_1",
                ),
            ),
            ("svchost.exe", Some("C:\\Windows.old\\Windows\\System32")),
            (
                "svchost.exe",
                Some("C:\\Windows\\servicing\\LCU\\Package_for_RollupFix\\amd64_x"),
            ),
            ("svchost.exe", Some("/mnt/win/Windows/System32")),
            (
                "svchost.exe",
                Some("/home/u/.wine/drive_c/windows/system32"),
            ),
            ("wmiprvse.exe", Some("C:\\Windows\\System32\\wbem")),
            ("explorer.exe", Some("C:\\Windows")),
            ("explorer.exe", Some("C:\\Windows\\SysWOW64")),
            ("svchost.exe", None),
            ("svchost.exe", Some("")),
            ("svchost.exe", Some("\\\\?\\")),
            ("svchost.dll", Some("C:\\Temp")),
            ("svchost.exe.mui", Some("C:\\Temp")),
            ("setup.exe", Some("C:\\Users\\bob\\Downloads")),
            ("notepad.exe", Some("C:\\Temp")),
            ("service.exe", None),
            ("explore.exe", None),
            ("jscript.exe", None),
            ("host.exe", None),
            ("dwn.exe", None),
            ("lsmx.exe", None),
            ("mass.exe", None),
            ("svch0st.txt", None),
            ("svch0st", None),
            ("archive.tar.gz", None),
            ("jquery.min.js", None),
            ("app.config.exe", None),
            ("my.report.v2.docx", None),
            ("photo.jpg", None),
            ("a..exe", None),
            ("a  .exe", None),
            ("...exe", None),
            (".exe", None),
            ("exe", None),
            ("", None),
            (".", None),
            ("....", None),
            ("pdf.exe", None),
            (".pdf.exe", None),
            ("Mañana café.pdf", None),
            ("年度報告.docx", None),
            ("dir.pdf.exe\\readme.txt", None),
        ];
        for (name, parent) in cases {
            assert_eq!(
                ids(name, *parent),
                [] as [&str; 0],
                "name {name:?} parent {parent:?}"
            );
        }
    }

    #[test]
    fn scores_directions_and_attack_ids() {
        let expect = [
            ("a\u{202E}b.exe", None, BIDI_CONTROL_ID, 35, "T1036.002"),
            ("invoice.pdf.exe", None, DOUBLE_EXT_ID, 25, "T1036.007"),
            ("invoice     .exe", None, PADDED_EXT_ID, 25, "T1036.007"),
            (
                "lsass.exe",
                Some("C:\\Temp"),
                SYSTEM_MASQUERADE_ID,
                30,
                "T1036.005",
            ),
            ("1sass.exe", None, LOOKALIKE_ID, 25, "T1036.005"),
        ];
        for (name, parent, id, score, attack) in expect {
            let signals = check_name(name, parent);
            assert_eq!(signals.len(), 1, "{name:?}");
            let s = &signals[0];
            assert_eq!(s.id, id);
            assert_eq!(s.score, score);
            assert_eq!(s.source, SignalSource::Name);
            assert_eq!(s.direction, Direction::Suspicious);
            assert_eq!(s.attack, [attack]);
            assert!(!s.reason.is_empty());
        }
    }

    #[test]
    fn name_tricks_alone_never_reach_suspicious() {
        // Everything at once: bidi + padded + double extension.
        let signals = check_name("invoice\u{202E}.pdf        .exe", Some("C:\\Temp"));
        assert_eq!(signals.len(), 3);
        let decision = decide(&signals, &Policy::default());
        assert_eq!(decision.verdict, Verdict::Clean);
    }

    #[test]
    fn one_edit_apart_cases() {
        let c = |s: &str| s.chars().collect::<Vec<_>>();
        for (a, b, expected) in [
            ("svchost", "svchost", false),
            ("svhost", "svchost", true),
            ("svchostt", "svchost", true),
            ("svchosd", "svchost", true),
            ("scvhost", "svchost", true),
            ("vschots", "svchost", false),
            ("", "a", true),
            ("", "", false),
            ("ab", "ba", true),
            ("abc", "cba", false),
            ("abcd", "ab", false),
        ] {
            assert_eq!(one_edit_apart(&c(a), &c(b)), expected, "{a} / {b}");
            assert_eq!(one_edit_apart(&c(b), &c(a)), expected, "{b} / {a}");
        }
    }

    #[test]
    fn system_names_are_not_lookalikes_of_each_other() {
        for name in SYSTEM_PROCESSES {
            assert!(
                check_name(&format!("{name}.exe"), None).is_empty(),
                "{name}.exe flagged without a directory"
            );
            assert!(
                check_name(&format!("{name}.exe"), Some("C:\\Windows\\System32")).is_empty(),
                "{name}.exe flagged in System32"
            );
        }
    }
}
