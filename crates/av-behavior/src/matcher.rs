// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! String normalization and field matchers for behaviour rules.
//!
//! Every value coming from a sensor is untrusted. Matching is **case-insensitive** for every
//! field (Windows treats paths, image names, registry keys and DNS names case-insensitively, and
//! the command-line parsers of the tools the rule pack targets accept flags in any case). Values
//! are normalized before matching and rule patterns are normalized the same way when a rule is
//! loaded, so a pattern can never be "un-matchable" because of a normalization difference:
//!
//! | Class | Normalization |
//! |---|---|
//! | path (`image`, `path`, `from`, `to`, …) | lower case, `/` → `\`, `\\?\` / `\??\` / `\\.\` prefixes stripped (`…\UNC\` → `\\`), NT device prefix → drive via [`DeviceMap`] (values only) |
//! | name (`image_name`, `file_name`, `extension`, …) | lower case; extensions without the leading dot |
//! | command line | lower case, `^` and `"` removed, en/em dashes → `-`, whitespace runs → one space, trimmed |
//! | registry key | lower case, `HKEY_LOCAL_MACHINE\` / `HKLM\` → `\registry\machine\`, `HKEY_USERS\` / `HKU\` → `\registry\user\` |
//! | DNS name | lower case, trailing `.` removed |
//! | text (everything else) | lower case |

use std::fmt;

use serde::{Deserialize, Serialize};

/// Maximum length of one rule pattern in bytes.
pub const MAX_PATTERN_BYTES: usize = 512;
/// Maximum number of patterns in one matcher list.
pub const MAX_PATTERNS_PER_LIST: usize = 64;
/// Maximum number of `*` wildcards in one glob pattern.
pub const MAX_GLOB_STARS: usize = 16;
/// Values longer than this many characters are cut before matching (sensors already truncate
/// command lines; this is the engine's own bound on matching cost).
pub const MAX_MATCH_VALUE_CHARS: usize = 32 * 1024;

/// Maps NT device prefixes (as ETW reports image paths, e.g. `\Device\HarddiskVolume3`) to DOS
/// prefixes (`C:`), so that full-path patterns written with drive letters also match NT paths.
/// The Windows sensor fills it (for example from `QueryDosDeviceW`); basename fields
/// (`image_name`, `file_name`) work without any mapping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMap {
    /// (lower-case device prefix without trailing `\`, lower-case replacement), longest first.
    entries: Vec<(String, String)>,
}

impl DeviceMap {
    /// An empty map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a mapping, e.g. `insert(r"\Device\HarddiskVolume3", "C:")` or
    /// `insert(r"\SystemRoot", r"C:\Windows")`. Trailing backslashes are ignored; an empty
    /// device prefix is ignored.
    pub fn insert(&mut self, device: &str, replacement: &str) {
        let device = device
            .to_lowercase()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_owned();
        if device.is_empty() {
            return;
        }
        let replacement = replacement
            .to_lowercase()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_owned();
        self.entries.retain(|(d, _)| *d != device);
        self.entries.push((device, replacement));
        // Longest prefix first so `\device\harddiskvolume10` wins over `…volume1`.
        self.entries
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
    }

    /// Number of mappings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the map is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The DOS form of a raw sensor path with its case preserved (for opening the file, not
    /// for matching): `\\?\` / `\??\` / `\\.\` prefixes are stripped and a mapped NT device prefix is
    /// replaced by its drive (`\Device\HarddiskVolume3\Users\A.txt` → `C:\Users\A.txt`).
    /// Paths without a mapped device are returned with only the prefix stripped.
    #[must_use]
    pub fn to_dos(&self, raw: &str) -> String {
        let s = raw.replace('/', "\\");
        let s = if let Some(rest) =
            strip_prefix_ci(&s, r"\\?\unc\").or_else(|| strip_prefix_ci(&s, r"\??\unc\"))
        {
            format!(r"\\{rest}")
        } else {
            strip_prefix_ci(&s, r"\\?\")
                .or_else(|| strip_prefix_ci(&s, r"\??\"))
                .or_else(|| strip_prefix_ci(&s, r"\\.\"))
                .unwrap_or(&s)
                .to_owned()
        };
        for (device, replacement) in &self.entries {
            if let Some(rest) = strip_prefix_ci(&s, device)
                && (rest.is_empty() || rest.starts_with('\\'))
            {
                let drive = replacement.to_uppercase();
                return format!("{drive}{rest}");
            }
        }
        s
    }

    fn apply(&self, lower: &str) -> Option<String> {
        for (device, replacement) in &self.entries {
            if let Some(rest) = lower.strip_prefix(device.as_str())
                && (rest.is_empty() || rest.starts_with('\\'))
            {
                return Some(format!("{replacement}{rest}"));
            }
        }
        None
    }
}

/// `s` without `prefix` when it starts with it, ignoring ASCII case.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| s.get(prefix.len()..))
        .flatten()
}

/// Cuts `s` to at most `max` characters (on a character boundary).
fn bounded(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((idx, _)) => s.get(..idx).unwrap_or(s),
        None => s,
    }
}

/// Lower-cases a path, unifies separators, strips Win32/NT namespace prefixes and applies the
/// device map.
#[must_use]
pub fn normalize_path(raw: &str, map: &DeviceMap) -> String {
    let lower = bounded(raw, MAX_MATCH_VALUE_CHARS)
        .to_lowercase()
        .replace('/', "\\");
    let stripped = if let Some(rest) = lower
        .strip_prefix(r"\\?\unc\")
        .or_else(|| lower.strip_prefix(r"\??\unc\"))
    {
        format!(r"\\{rest}")
    } else if let Some(rest) = lower
        .strip_prefix(r"\\?\")
        .or_else(|| lower.strip_prefix(r"\??\"))
        .or_else(|| lower.strip_prefix(r"\\.\"))
    {
        rest.to_owned()
    } else {
        lower
    };
    map.apply(&stripped).unwrap_or(stripped)
}

/// The last path component of an already normalized path.
#[must_use]
pub fn basename(normalized: &str) -> &str {
    normalized.rsplit('\\').next().unwrap_or(normalized)
}

/// The extension (without the dot) of the last component of a normalized path; empty if none.
#[must_use]
pub fn extension(normalized: &str) -> &str {
    basename(normalized)
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
}

/// Normalizes a command line: lower case, carets and double quotes removed, dash look-alikes
/// mapped to `-`, whitespace collapsed. Defeats the cheapest obfuscations
/// (`v^ssadmin "delete" SHADOWS`, `–EncodedCommand`).
#[must_use]
pub fn normalize_command_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_MATCH_VALUE_CHARS));
    let mut pending_space = false;
    for c in bounded(raw, MAX_MATCH_VALUE_CHARS).chars() {
        let c = match c {
            '^' | '"' => continue,
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            c => c,
        };
        if c.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && !out.is_empty() {
            out.push(' ');
        }
        pending_space = false;
        out.extend(c.to_lowercase());
    }
    out
}

/// Normalizes a registry key path (native `\REGISTRY\…` form; common aliases mapped; trailing
/// `\` removed so `…\Run\` and `…\Run` compare equal).
#[must_use]
pub fn normalize_registry_key(raw: &str) -> String {
    let lower = bounded(raw, MAX_MATCH_VALUE_CHARS)
        .to_lowercase()
        .replace('/', "\\");
    let lower = lower.trim_end_matches('\\');
    for (alias, native) in [
        ("hkey_local_machine\\", "\\registry\\machine\\"),
        ("hklm\\", "\\registry\\machine\\"),
        ("hkey_users\\", "\\registry\\user\\"),
        ("hku\\", "\\registry\\user\\"),
    ] {
        if let Some(rest) = lower.strip_prefix(alias) {
            return format!("{native}{rest}");
        }
    }
    lower.to_owned()
}

/// Normalizes a DNS name (lower case, trailing dot removed).
#[must_use]
pub fn normalize_dns(raw: &str) -> String {
    bounded(raw, MAX_MATCH_VALUE_CHARS)
        .to_lowercase()
        .trim_end_matches('.')
        .to_owned()
}

/// Normalizes free text (lower case).
#[must_use]
pub fn normalize_text(raw: &str) -> String {
    bounded(raw, MAX_MATCH_VALUE_CHARS).to_lowercase()
}

/// How the values of a field (and the patterns written for it) are normalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Norm {
    /// Full path.
    Path,
    /// Basename or extension (lower case; extension patterns lose a leading dot).
    Name,
    /// Extension (lower case, leading dot stripped from patterns).
    Extension,
    /// Command line.
    CommandLine,
    /// Registry key.
    Registry,
    /// DNS name.
    Dns,
    /// Anything else.
    Text,
}

impl Norm {
    /// Normalizes a rule pattern for this class. Paths are not device-mapped (patterns are
    /// written with drive letters or basenames).
    pub(crate) fn pattern(self, raw: &str) -> String {
        match self {
            Self::Path => normalize_path(raw, &DeviceMap::default()),
            Self::Name | Self::Text => normalize_text(raw),
            Self::Extension => normalize_text(raw).trim_start_matches('.').to_owned(),
            Self::CommandLine => {
                // Values are trimmed with single spaces between tokens, but a pattern's leading /
                // trailing whitespace is a token boundary (`" -e "` must not match
                // `-executionpolicy`), so it is kept as one space.
                let core = normalize_command_line(raw);
                if core.is_empty() {
                    return core;
                }
                let lead = if raw.starts_with(char::is_whitespace) {
                    " "
                } else {
                    ""
                };
                let trail = if raw.ends_with(char::is_whitespace) {
                    " "
                } else {
                    ""
                };
                format!("{lead}{core}{trail}")
            }
            Self::Registry => normalize_registry_key(raw),
            Self::Dns => normalize_dns(raw),
        }
    }
}

/// A compiled glob: `*` matches any run of characters (including `\`), `?` exactly one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Glob {
    /// The pattern split at `*`.
    segments: Vec<Vec<char>>,
    /// Whether the pattern starts / ends with `*`.
    open_start: bool,
    open_end: bool,
}

fn seg_matches_at(value: &[char], at: usize, seg: &[char]) -> bool {
    let Some(window) = at.checked_add(seg.len()).and_then(|end| value.get(at..end)) else {
        return false;
    };
    window
        .iter()
        .zip(seg.iter())
        .all(|(v, p)| *p == '?' || v == p)
}

impl Glob {
    pub(crate) fn new(pattern: &str) -> Self {
        let segments: Vec<Vec<char>> = pattern.split('*').map(|s| s.chars().collect()).collect();
        Self {
            segments,
            open_start: pattern.starts_with('*'),
            open_end: pattern.ends_with('*'),
        }
    }

    /// Greedy leftmost matching of the `*`-separated segments; correct for `*`/`?` globs and
    /// linear in the value length per segment.
    pub(crate) fn matches(&self, value: &str) -> bool {
        let value: Vec<char> = value.chars().collect();
        let n = value.len();
        let segs: Vec<&[char]> = self.segments.iter().map(Vec::as_slice).collect();
        match segs.as_slice() {
            [] => n == 0,
            [only] => only.len() == n && seg_matches_at(&value, 0, only),
            [first, middle @ .., last] => {
                let mut pos = 0usize;
                if !self.open_start || !first.is_empty() {
                    if !seg_matches_at(&value, 0, first) {
                        return false;
                    }
                    pos = first.len();
                }
                let Some(tail_start) = n.checked_sub(last.len()) else {
                    return false;
                };
                if tail_start < pos {
                    return false;
                }
                for seg in middle {
                    if seg.is_empty() {
                        continue;
                    }
                    let mut found = None;
                    let mut at = pos;
                    while at.saturating_add(seg.len()) <= tail_start {
                        if seg_matches_at(&value, at, seg) {
                            found = Some(at);
                            break;
                        }
                        at = at.saturating_add(1);
                    }
                    match found {
                        Some(at) => pos = at.saturating_add(seg.len()),
                        None => return false,
                    }
                }
                if !self.open_end || !last.is_empty() {
                    seg_matches_at(&value, tail_start, last)
                } else {
                    true
                }
            }
        }
    }
}

/// A compiled field matcher: every kind present must match (AND); inside one kind, any pattern
/// (OR) — except `contains_all`, where every pattern must occur.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Matcher {
    pub(crate) exact: Vec<String>,
    pub(crate) suffix: Vec<String>,
    pub(crate) contains: Vec<String>,
    pub(crate) contains_all: Vec<String>,
    pub(crate) globs: Vec<Glob>,
}

impl Matcher {
    /// Whether one normalized value satisfies the matcher.
    pub(crate) fn matches(&self, value: &str) -> bool {
        (self.exact.is_empty() || self.exact.iter().any(|p| p == value))
            && (self.suffix.is_empty() || self.suffix.iter().any(|p| value.ends_with(p.as_str())))
            && (self.contains.is_empty()
                || self.contains.iter().any(|p| value.contains(p.as_str())))
            && self.contains_all.iter().all(|p| value.contains(p.as_str()))
            && (self.globs.is_empty() || self.globs.iter().any(|g| g.matches(value)))
    }
}

/// One field matcher as written in a rule file. In TOML it is either a table with one or more
/// of the keys below, or a shorthand: a string (= `exact`), an array of strings (= `any_of`) or
/// a boolean (= `exact = "true"` / `"false"`, for flag fields like `extension_changed`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatcherSpec {
    /// The value equals this string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact: Option<String>,
    /// The value equals one of these strings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any_of: Option<Vec<String>>,
    /// The value ends with one of these strings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<OneOrMany>,
    /// The value contains one of these strings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<OneOrMany>,
    /// The value contains every one of these strings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains_all: Option<Vec<String>>,
    /// The value matches one of these globs (`*` any run, `?` one character).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<OneOrMany>,
}

/// A string or a list of strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct OneOrMany(pub Vec<String>);

impl<'de> Deserialize<'de> for OneOrMany {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OneOrMany;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or an array of strings")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<OneOrMany, E> {
                Ok(OneOrMany(vec![v.to_owned()]))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<OneOrMany, A::Error> {
                let mut out = Vec::new();
                while let Some(s) = seq.next_element::<String>()? {
                    if out.len() >= MAX_PATTERNS_PER_LIST {
                        return Err(serde::de::Error::custom(format!(
                            "more than {MAX_PATTERNS_PER_LIST} patterns in one list"
                        )));
                    }
                    out.push(s);
                }
                Ok(OneOrMany(out))
            }
        }
        d.deserialize_any(V)
    }
}

/// Shorthand-aware wrapper used by the rule file parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatcherInput(pub(crate) MatcherSpec);

impl<'de> Deserialize<'de> for MatcherInput {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = MatcherInput;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a matcher table (exact / any_of / suffix / contains / contains_all / glob), \
                     a string, an array of strings or a boolean",
                )
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<MatcherInput, E> {
                Ok(MatcherInput(MatcherSpec {
                    exact: Some(v.to_string()),
                    ..MatcherSpec::default()
                }))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<MatcherInput, E> {
                Ok(MatcherInput(MatcherSpec {
                    exact: Some(v.to_owned()),
                    ..MatcherSpec::default()
                }))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> Result<MatcherInput, A::Error> {
                let list =
                    OneOrMany::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))?;
                Ok(MatcherInput(MatcherSpec {
                    any_of: Some(list.0),
                    ..MatcherSpec::default()
                }))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<MatcherInput, A::Error> {
                MatcherSpec::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(MatcherInput)
            }
        }
        d.deserialize_any(V)
    }
}

/// Why a matcher could not be compiled.
pub(crate) fn compile(spec: &MatcherSpec, norm: Norm) -> Result<Matcher, String> {
    fn check_list(kind: &str, list: &[String]) -> Result<(), String> {
        if list.is_empty() {
            return Err(format!("`{kind}` must not be empty"));
        }
        if list.len() > MAX_PATTERNS_PER_LIST {
            return Err(format!(
                "`{kind}` has more than {MAX_PATTERNS_PER_LIST} patterns"
            ));
        }
        for p in list {
            if p.is_empty() {
                return Err(format!("`{kind}` contains an empty pattern"));
            }
            if p.len() > MAX_PATTERN_BYTES {
                return Err(format!(
                    "`{kind}` pattern longer than {MAX_PATTERN_BYTES} bytes"
                ));
            }
            if p.chars().any(char::is_control) {
                return Err(format!("`{kind}` pattern contains a control character"));
            }
        }
        Ok(())
    }
    let norm_all =
        |list: &[String]| -> Vec<String> { list.iter().map(|p| norm.pattern(p)).collect() };

    let mut m = Matcher::default();
    let mut any = false;
    if let Some(e) = &spec.exact {
        check_list("exact", std::slice::from_ref(e))?;
        m.exact.push(norm.pattern(e));
        any = true;
    }
    if let Some(list) = &spec.any_of {
        if spec.exact.is_some() {
            return Err("use either `exact` or `any_of`, not both".to_owned());
        }
        check_list("any_of", list)?;
        m.exact = norm_all(list);
        any = true;
    }
    if let Some(OneOrMany(list)) = &spec.suffix {
        check_list("suffix", list)?;
        m.suffix = norm_all(list);
        any = true;
    }
    if let Some(OneOrMany(list)) = &spec.contains {
        check_list("contains", list)?;
        m.contains = norm_all(list);
        any = true;
    }
    if let Some(list) = &spec.contains_all {
        check_list("contains_all", list)?;
        m.contains_all = norm_all(list);
        any = true;
    }
    if let Some(OneOrMany(list)) = &spec.glob {
        check_list("glob", list)?;
        for p in list {
            if p.matches('*').count() > MAX_GLOB_STARS {
                return Err(format!(
                    "glob pattern has more than {MAX_GLOB_STARS} `*` wildcards"
                ));
            }
            let normalized = norm.pattern(p);
            if normalized.is_empty() {
                return Err("a glob pattern is empty after normalization".to_owned());
            }
            m.globs.push(Glob::new(&normalized));
        }
        any = true;
    }
    if !any {
        return Err(
            "empty matcher (use exact / any_of / suffix / contains / contains_all / glob)"
                .to_owned(),
        );
    }
    // A pattern that normalizes to nothing (e.g. `"^"` for a command line) would match oddly.
    if m.exact
        .iter()
        .chain(&m.suffix)
        .chain(&m.contains)
        .chain(&m.contains_all)
        .any(String::is_empty)
    {
        return Err("a pattern is empty after normalization".to_owned());
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization_and_device_map() {
        let mut map = DeviceMap::new();
        map.insert(r"\Device\HarddiskVolume1", "C:");
        map.insert(r"\Device\HarddiskVolume10\", "D:");
        assert_eq!(
            normalize_path(r"\Device\HarddiskVolume1\Windows\System32\CMD.EXE", &map),
            r"c:\windows\system32\cmd.exe"
        );
        assert_eq!(
            normalize_path(r"\Device\HarddiskVolume10\x.exe", &map),
            r"d:\x.exe"
        );
        // A prefix must end at a component boundary.
        assert_eq!(
            normalize_path(r"\Device\HarddiskVolume12\x.exe", &map),
            r"\device\harddiskvolume12\x.exe"
        );
        assert_eq!(normalize_path(r"\??\C:\a\b", &map), r"c:\a\b");
        assert_eq!(normalize_path(r"\\?\C:/a/b", &map), r"c:\a\b");
        assert_eq!(
            normalize_path(r"\\?\UNC\srv\share\x", &map),
            r"\\srv\share\x"
        );
        assert_eq!(basename(r"c:\a\b.exe"), "b.exe");
        assert_eq!(basename("b.exe"), "b.exe");
        assert_eq!(extension(r"c:\a.b\c.docx.locked"), "locked");
        assert_eq!(extension(r"c:\a.b\noext"), "");
        assert_eq!(map.len(), 2);
        map.insert(r"\Device\HarddiskVolume1", "E:");
        assert_eq!(map.len(), 2);
        map.insert("", "X:");
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn command_line_normalization() {
        assert_eq!(
            normalize_command_line("  V^SSADMIN.exe  \"Delete\"\t Shadows /All  "),
            "vssadmin.exe delete shadows /all"
        );
        assert_eq!(
            normalize_command_line("powershell \u{2013}EncodedCommand AAA"),
            "powershell -encodedcommand aaa"
        );
        assert_eq!(normalize_command_line(""), "");
    }

    #[test]
    fn registry_and_dns_normalization() {
        assert_eq!(
            normalize_registry_key(r"HKLM\Software\X"),
            r"\registry\machine\software\x"
        );
        assert_eq!(
            normalize_registry_key(r"HKEY_USERS\S-1\Y"),
            r"\registry\user\s-1\y"
        );
        // A trailing separator must not defeat suffix matches (B-0003 `…\run`).
        assert_eq!(
            normalize_registry_key(
                r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\"
            ),
            r"\registry\machine\software\microsoft\windows\currentversion\run"
        );
        assert_eq!(normalize_registry_key(r"HKLM\X\\"), r"\registry\machine\x");
        assert_eq!(normalize_dns("Example.COM."), "example.com");
    }

    #[test]
    fn dos_form_keeps_case() {
        let mut m = DeviceMap::new();
        m.insert(r"\Device\HarddiskVolume3", "c:");
        assert_eq!(
            m.to_dos(r"\Device\HarddiskVolume3\Users\Ann\Report.DOCX"),
            r"C:\Users\Ann\Report.DOCX"
        );
        assert_eq!(m.to_dos(r"\??\C:\X\y.txt"), r"C:\X\y.txt");
        assert_eq!(m.to_dos(r"\\?\UNC\srv\Share\a"), r"\\srv\Share\a");
        assert_eq!(
            m.to_dos(r"\Device\HarddiskVolume30\a"),
            r"\Device\HarddiskVolume30\a"
        );
        assert_eq!(m.to_dos("/tmp/a/B.txt"), r"\tmp\a\B.txt");
    }

    #[test]
    fn globs() {
        let g = |p: &str, v: &str| Glob::new(p).matches(v);
        assert!(g("*delete*shadows*", "vssadmin delete shadows /all"));
        assert!(!g("*delete*shadows*", "vssadmin list shadows"));
        assert!(g("abc", "abc"));
        assert!(!g("abc", "abcd"));
        assert!(g("a?c", "abc"));
        assert!(g("a*", "a"));
        assert!(g("*a", "a"));
        assert!(
            !g("ab*ba", "aba"),
            "first and last segments must not overlap"
        );
        assert!(g("ab*ba", "abba"));
        assert!(g("*", ""));
        assert!(g("**", "x"));
        assert!(!g("", "x"));
        assert!(g("", ""));
        assert!(g("c:\\*\\*.exe", "c:\\users\\a.exe"));
        assert!(g("?é*", "xé"));
        assert!(!g("*x*y", "yx"));
    }

    #[test]
    fn matcher_kinds_combine_with_and() {
        let spec = MatcherSpec {
            suffix: Some(OneOrMany(vec![".EXE".into()])),
            contains: Some(OneOrMany(vec!["\\Temp\\".into()])),
            ..MatcherSpec::default()
        };
        let m = compile(&spec, Norm::Path).unwrap();
        assert!(m.matches(r"c:\temp\x.exe"));
        assert!(!m.matches(r"c:\temp\x.dll"));
        assert!(!m.matches(r"c:\other\x.exe"));
        let all = compile(
            &MatcherSpec {
                contains_all: Some(vec!["a".into(), "b".into()]),
                ..MatcherSpec::default()
            },
            Norm::Text,
        )
        .unwrap();
        assert!(all.matches("xaxb"));
        assert!(!all.matches("xax"));
    }

    #[test]
    fn matcher_validation() {
        assert!(compile(&MatcherSpec::default(), Norm::Text).is_err());
        let both = MatcherSpec {
            exact: Some("a".into()),
            any_of: Some(vec!["b".into()]),
            ..MatcherSpec::default()
        };
        assert!(compile(&both, Norm::Text).is_err());
        let long = MatcherSpec {
            exact: Some("a".repeat(MAX_PATTERN_BYTES + 1)),
            ..MatcherSpec::default()
        };
        assert!(compile(&long, Norm::Text).is_err());
        let stars = MatcherSpec {
            glob: Some(OneOrMany(vec!["a*".repeat(MAX_GLOB_STARS + 1)])),
            ..MatcherSpec::default()
        };
        assert!(compile(&stars, Norm::Text).is_err());
        let empty_list = MatcherSpec {
            any_of: Some(vec![]),
            ..MatcherSpec::default()
        };
        assert!(compile(&empty_list, Norm::Text).is_err());
        let caret = MatcherSpec {
            contains: Some(OneOrMany(vec!["^".into()])),
            ..MatcherSpec::default()
        };
        assert!(compile(&caret, Norm::CommandLine).is_err());
        let blank = MatcherSpec {
            contains: Some(OneOrMany(vec!["  ".into()])),
            ..MatcherSpec::default()
        };
        assert!(compile(&blank, Norm::CommandLine).is_err());
        // Pattern boundary whitespace is kept: a short flag does not match a longer one.
        let flag = compile(
            &MatcherSpec {
                contains: Some(OneOrMany(vec!["  -E   ".into()])),
                ..MatcherSpec::default()
            },
            Norm::CommandLine,
        )
        .unwrap();
        assert!(flag.matches(&normalize_command_line("powershell -e abc")));
        assert!(!flag.matches(&normalize_command_line("powershell -ExecutionPolicy x")));
        let ext = compile(
            &MatcherSpec {
                exact: Some(".LOCKED".into()),
                ..MatcherSpec::default()
            },
            Norm::Extension,
        )
        .unwrap();
        assert!(ext.matches("locked"));
    }

    #[test]
    fn long_values_are_bounded() {
        let long = "a".repeat(MAX_MATCH_VALUE_CHARS + 100);
        assert_eq!(normalize_text(&long).len(), MAX_MATCH_VALUE_CHARS);
        assert_eq!(normalize_command_line(&long).len(), MAX_MATCH_VALUE_CHARS);
    }
}
