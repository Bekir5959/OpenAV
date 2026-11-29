// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded parser for Linux `/proc/<pid>/maps` (development backend).
//!
//! The text is produced by the kernel, but path names come from the scanned process (it can map
//! files with arbitrary names), so the parser treats every line as untrusted: malformed lines are
//! counted, never trusted, and labels are sanitised and truncated.

use crate::region::{Protection, Region, RegionKind};

/// Maximum label length in characters.
pub const MAX_LABEL_CHARS: usize = 260;

/// Result of parsing a maps file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapsParse {
    /// Parsed regions, in file order.
    pub regions: Vec<Region>,
    /// Lines that could not be parsed.
    pub malformed: usize,
    /// More than `max_regions` lines were present; the rest was not parsed.
    pub truncated: bool,
}

fn sanitize(label: &str) -> String {
    label
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(MAX_LABEL_CHARS)
        .collect()
}

/// Parses one maps line.
#[must_use]
pub fn parse_line(line: &str) -> Option<Region> {
    let mut rest = line.trim_start();
    let mut field = || -> Option<&str> {
        let r = rest.trim_start();
        let end = r.find(char::is_whitespace).unwrap_or(r.len());
        let (f, tail) = r.split_at(end);
        rest = tail;
        (!f.is_empty()).then_some(f)
    };
    let range = field()?;
    let perms = field()?.as_bytes();
    let _offset = field()?;
    let _dev = field()?;
    let _inode = field()?;
    let path = rest.trim();
    let (start, end) = range.split_once('-')?;
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    if end < start || perms.len() != 4 {
        return None;
    }
    let flag = |i: usize, c: u8| perms.get(i).copied() == Some(c);
    let protection = Protection {
        read: flag(0, b'r'),
        write: flag(1, b'w'),
        execute: flag(2, b'x'),
        guard: false,
    };
    let shared = flag(3, b's');
    let (kind, special) = classify(path, shared);
    Some(Region {
        base: start,
        size: end.saturating_sub(start),
        allocation_base: start,
        protection,
        kind,
        special,
        label: (!path.is_empty()).then(|| sanitize(path)),
    })
}

/// Maps a Linux mapping to the Windows-style kind used by the heuristics.
fn classify(path: &str, shared: bool) -> (RegionKind, bool) {
    match path {
        "" | "[heap]" | "[stack]" => {
            if shared {
                (RegionKind::Mapped, false)
            } else {
                (RegionKind::Private, false)
            }
        }
        "[vdso]" => (RegionKind::Image, false),
        p if p.starts_with("[stack:") || p.starts_with("[anon:") => (RegionKind::Private, false),
        // [vvar], [vvar_vclock], [vsyscall], [uprobes] and future pseudo mappings.
        p if p.starts_with('[') => (RegionKind::Image, true),
        p if p.starts_with("/memfd:") || p.ends_with(" (deleted)") || p.starts_with("/dev/") => {
            (RegionKind::Mapped, false)
        }
        _ if shared => (RegionKind::Mapped, false),
        _ => (RegionKind::Image, false),
    }
}

/// Parses a whole maps file, keeping at most `max_regions` regions.
#[must_use]
pub fn parse_maps(text: &[u8], max_regions: usize) -> MapsParse {
    let text = String::from_utf8_lossy(text);
    let mut out = MapsParse {
        regions: Vec::new(),
        malformed: 0,
        truncated: false,
    };
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if out.regions.len() >= max_regions {
            out.truncated = true;
            break;
        }
        match parse_line(line) {
            Some(r) => out.regions.push(r),
            None => out.malformed = out.malformed.saturating_add(1),
        }
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
5581e0a00000-5581e0a22000 r--p 00000000 08:01 1234   /usr/bin/av-sim
5581e0a22000-5581e0b00000 r-xp 00022000 08:01 1234   /usr/bin/av-sim
5581e1000000-5581e1021000 rw-p 00000000 00:00 0      [heap]
7f0000000000-7f0000001000 rw-p 00000000 00:00 0
7f0000001000-7f0000002000 r-xp 00000000 00:00 0
7f0000002000-7f0000003000 rwxs 00000000 00:01 77     /memfd:payload (deleted)
7f0000003000-7f0000004000 ---p 00000000 00:00 0
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0      [stack]
7ffd00100000-7ffd00104000 r--p 00000000 00:00 0      [vvar]
7ffd00104000-7ffd00106000 r-xp 00000000 00:00 0      [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0  [vsyscall]
garbage line
";

    #[test]
    fn parses_and_classifies() {
        let p = parse_maps(SAMPLE.as_bytes(), 100);
        assert_eq!((p.regions.len(), p.malformed, p.truncated), (11, 1, false));
        let r = &p.regions;
        assert_eq!(r[0].kind, RegionKind::Image);
        assert_eq!(r[0].label.as_deref(), Some("/usr/bin/av-sim"));
        assert_eq!((r[1].base, r[1].size), (0x5581_e0a2_2000, 0xde000));
        assert_eq!(r[1].protection.text(), "r-x");
        assert_eq!(r[2].kind, RegionKind::Private);
        assert_eq!(
            (r[3].kind, r[3].label.as_deref()),
            (RegionKind::Private, None)
        );
        assert_eq!(
            (r[4].kind, r[4].protection.text().as_str()),
            (RegionKind::Private, "r-x")
        );
        assert_eq!(r[5].kind, RegionKind::Mapped);
        assert!(r[6].unscannable_reason().is_some());
        assert_eq!(r[7].kind, RegionKind::Private);
        assert!(r[8].special && r[10].special);
        assert!(!r[9].special);
    }

    #[test]
    fn bounded_and_hostile_input() {
        let p = parse_maps(SAMPLE.as_bytes(), 3);
        assert_eq!((p.regions.len(), p.truncated), (3, true));
        assert!(parse_line("2000-1000 r--p 0 0:0 0").is_none());
        assert!(parse_line("1000-2000 r--pp 0 0:0 0").is_none());
        assert!(parse_line("1000-zz r--p 0 0:0 0").is_none());
        assert!(parse_line("1000-2000 r--p 0 0:0").is_none());
        let long = format!("1000-2000 r--p 0 0:0 1 /x{}\u{7}", "a".repeat(5000));
        let r = parse_line(&long).unwrap();
        let label = r.label.unwrap();
        assert_eq!(label.chars().count(), MAX_LABEL_CHARS);
        assert!(!label.chars().any(char::is_control));
        assert_eq!(parse_maps(&[0xFF, 0xFE, b'\n'], 10).malformed, 1);
    }
}
