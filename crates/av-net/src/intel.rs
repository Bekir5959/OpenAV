// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Network indicator lists (WP B, D-403): CIDR prefixes, domain names, JA3 and JA4 fingerprints.
//!
//! # File format
//!
//! UTF-8 text, one entry per line, `#` starts a comment, blank lines are ignored:
//!
//! ```text
//! # kind           value                                   id                 score
//! cidr             192.0.2.0/24                            NET-EXAMPLE-C2     50
//! cidr             2001:db8::/32                           NET-EXAMPLE-C2-V6  50
//! domain           c2.example                              NET-EXAMPLE-DOM    40
//! domain-suffix    example.net                             NET-EXAMPLE-ZONE   30
//! ja3              ada70206e40642a3e4461f35503241d5        NET-EXAMPLE-JA3    20
//! ja4              t13d1516h2_8daaf6152771_e5627efa2ab1    NET-EXAMPLE-JA4    20
//! ```
//!
//! - `cidr`: an IPv4 or IPv6 prefix (a bare address means /32 or /128); host bits must be zero.
//!   IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are also matched against IPv4 prefixes.
//! - `domain`: that exact name; `domain-suffix`: the name and every name below it
//!   (`example.net` matches `a.example.net` but never `badexample.net`). Names are compared in
//!   lower case without a trailing dot.
//! - `ja3`: 32 hex digits (the MD5); `ja4`: the `ja4` client fingerprint.
//! - `id`: `NET-` followed by upper-case letters, digits and `-` (at most 64 characters).
//! - `score`: 1–60 (the cap of the `Network` source; D-403).
//!
//! The loader is bounded ([`MAX_LIST_FILE`], [`MAX_LINE`], [`MAX_ENTRIES`], [`MAX_LIST_FILES`])
//! and reports the first error with its file and line.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde::Serialize;

/// Largest list file read.
pub const MAX_LIST_FILE: u64 = 16 * 1024 * 1024;
/// Longest line accepted.
pub const MAX_LINE: usize = 1024;
/// Most entries over all loaded lists.
pub const MAX_ENTRIES: usize = 1_000_000;
/// Most list files in a directory.
pub const MAX_LIST_FILES: usize = 64;
/// Highest score an entry may carry (the `Network` cap).
pub const MAX_SCORE: u8 = 60;

/// Kind of an indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndicatorKind {
    /// IP prefix.
    Cidr,
    /// Exact domain name.
    Domain,
    /// Domain name and its subdomains.
    DomainSuffix,
    /// JA3 MD5.
    Ja3,
    /// JA4 client fingerprint.
    Ja4,
}

impl IndicatorKind {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "cidr" => Self::Cidr,
            "domain" => Self::Domain,
            "domain-suffix" => Self::DomainSuffix,
            "ja3" => Self::Ja3,
            "ja4" => Self::Ja4,
            _ => return None,
        })
    }

    /// The spelling used in list files.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cidr => "cidr",
            Self::Domain => "domain",
            Self::DomainSuffix => "domain-suffix",
            Self::Ja3 => "ja3",
            Self::Ja4 => "ja4",
        }
    }
}

/// One list entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Indicator {
    /// Stable id (`NET-…`).
    pub id: String,
    /// Kind.
    pub kind: IndicatorKind,
    /// The normalized value (`192.0.2.0/24`, `c2.example`, lower-case hex, …).
    pub value: String,
    /// Score of a hit (1–60).
    pub score: u8,
    /// File name of the list it came from.
    pub list: String,
}

/// A list error with its location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListError {
    /// File (or `<memory>`).
    pub file: String,
    /// 1-based line, 0 for file-level errors.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            write!(f, "{}: {}", self.file, self.message)
        } else {
            write!(f, "{}:{}: {}", self.file, self.line, self.message)
        }
    }
}

impl std::error::Error for ListError {}

/// All loaded indicators with their lookup indexes.
#[derive(Debug, Clone, Default)]
pub struct IndicatorSet {
    entries: Vec<Indicator>,
    /// prefix length → masked network → entry indexes.
    v4: BTreeMap<u8, HashMap<u32, Vec<usize>>>,
    v6: BTreeMap<u8, HashMap<u128, Vec<usize>>>,
    exact: HashMap<(IndicatorKind, String), Vec<usize>>,
    suffix: HashMap<String, Vec<usize>>,
}

impl IndicatorSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entry counts per kind.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<IndicatorKind, usize> {
        let mut out = BTreeMap::new();
        for e in &self.entries {
            let c = out.entry(e.kind).or_insert(0usize);
            *c = c.saturating_add(1);
        }
        out
    }

    /// Loads every `*.txt` file of `dir` (sorted by name).
    ///
    /// # Errors
    /// The first I/O or format error.
    pub fn load_dir(dir: &Path) -> Result<Self, ListError> {
        let file_err = |m: String| ListError {
            file: dir.display().to_string(),
            line: 0,
            message: m,
        };
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| file_err(e.to_string()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "txt") && p.is_file())
            .collect();
        files.sort();
        if files.len() > MAX_LIST_FILES {
            return Err(file_err(format!("more than {MAX_LIST_FILES} list files")));
        }
        let mut set = Self::new();
        for f in files {
            set.load_file(&f)?;
        }
        Ok(set)
    }

    /// Loads one list file.
    ///
    /// # Errors
    /// I/O or format errors.
    pub fn load_file(&mut self, path: &Path) -> Result<(), ListError> {
        use std::io::Read as _;
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let err = |m: String| ListError {
            file: name.clone(),
            line: 0,
            message: m,
        };
        let file = std::fs::File::open(path).map_err(|e| err(e.to_string()))?;
        let mut text = String::new();
        file.take(MAX_LIST_FILE.saturating_add(1))
            .read_to_string(&mut text)
            .map_err(|e| err(e.to_string()))?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_LIST_FILE {
            return Err(err(format!("larger than {MAX_LIST_FILE} bytes")));
        }
        self.load_str(&name, &text)
    }

    /// Loads list text; `name` labels the entries and errors.
    ///
    /// # Errors
    /// The first format error, with its line; nothing of `text` is added then.
    pub fn load_str(&mut self, name: &str, text: &str) -> Result<(), ListError> {
        let mut parsed = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line_no = i.saturating_add(1);
            let err = |m: &str| ListError {
                file: name.to_owned(),
                line: line_no,
                message: m.to_owned(),
            };
            if raw.len() > MAX_LINE {
                return Err(err("line too long"));
            }
            let line = raw.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let mut f = line.split_ascii_whitespace();
            let (Some(kind), Some(value), Some(id), Some(score), None) =
                (f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                return Err(err("expected: <kind> <value> <id> <score>"));
            };
            let kind = IndicatorKind::parse(kind).ok_or_else(|| err("unknown kind"))?;
            let value = normalize_value(kind, value).map_err(&err)?;
            if !valid_id(id) {
                return Err(err(
                    "id must be NET- followed by A-Z, 0-9 or '-' (at most 64)",
                ));
            }
            let score: u8 = score
                .parse()
                .ok()
                .filter(|s| (1..=MAX_SCORE).contains(s))
                .ok_or_else(|| err("score must be 1-60"))?;
            if self.entries.len().saturating_add(parsed.len()) >= MAX_ENTRIES {
                return Err(err("too many entries"));
            }
            parsed.push(Indicator {
                id: id.to_owned(),
                kind,
                value,
                score,
                list: name.to_owned(),
            });
        }
        for e in parsed {
            self.insert(e);
        }
        Ok(())
    }

    fn insert(&mut self, e: Indicator) {
        let idx = self.entries.len();
        match e.kind {
            IndicatorKind::Cidr => {
                if let Some((net, len)) = parse_cidr(&e.value) {
                    match net {
                        IpAddr::V4(a) => self
                            .v4
                            .entry(len)
                            .or_default()
                            .entry(u32::from(a))
                            .or_default()
                            .push(idx),
                        IpAddr::V6(a) => self
                            .v6
                            .entry(len)
                            .or_default()
                            .entry(u128::from(a))
                            .or_default()
                            .push(idx),
                    }
                }
            }
            IndicatorKind::DomainSuffix => {
                self.suffix.entry(e.value.clone()).or_default().push(idx)
            }
            kind => self
                .exact
                .entry((kind, e.value.clone()))
                .or_default()
                .push(idx),
        }
        self.entries.push(e);
    }

    fn collect(&self, idx: impl IntoIterator<Item = usize>) -> Vec<&Indicator> {
        let mut out: Vec<&Indicator> = idx
            .into_iter()
            .filter_map(|i| self.entries.get(i))
            .collect();
        out.sort_by(|a, b| (a.id.as_str(), a.list.as_str()).cmp(&(b.id.as_str(), b.list.as_str())));
        out.dedup_by(|a, b| a.id == b.id);
        out
    }

    /// Entries whose prefix contains `addr`.
    #[must_use]
    pub fn match_ip(&self, addr: IpAddr) -> Vec<&Indicator> {
        // An IPv4 address and its IPv4-mapped IPv6 form are the same peer: look both up.
        let (v4, v6) = match addr {
            IpAddr::V4(a) => (Some(u32::from(a)), u128::from(a.to_ipv6_mapped())),
            IpAddr::V6(a) => (a.to_ipv4_mapped().map(u32::from), u128::from(a)),
        };
        let mut hits = Vec::new();
        if let Some(a) = v4 {
            for (len, map) in &self.v4 {
                if let Some(v) = map.get(&mask_v4(a, *len)) {
                    hits.extend_from_slice(v);
                }
            }
        }
        for (len, map) in &self.v6 {
            if let Some(v) = map.get(&mask_v6(v6, *len)) {
                hits.extend_from_slice(v);
            }
        }
        self.collect(hits)
    }

    /// Entries matching the DNS name `name` (exact or suffix).
    #[must_use]
    pub fn match_domain(&self, name: &str) -> Vec<&Indicator> {
        let name = normalize_name(name);
        let mut hits = Vec::new();
        if let Some(v) = self.exact.get(&(IndicatorKind::Domain, name.clone())) {
            hits.extend_from_slice(v);
        }
        let mut rest = name.as_str();
        loop {
            if let Some(v) = self.suffix.get(rest) {
                hits.extend_from_slice(v);
            }
            match rest.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => rest = parent,
                _ => break,
            }
        }
        self.collect(hits)
    }

    /// Entries for a JA3 MD5 or a JA4 fingerprint.
    #[must_use]
    pub fn match_fingerprint(&self, kind: IndicatorKind, value: &str) -> Vec<&Indicator> {
        let key = (kind, value.to_ascii_lowercase());
        self.collect(self.exact.get(&key).into_iter().flatten().copied())
    }
}

fn mask_v4(a: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        a & (u32::MAX << (32u8.saturating_sub(len)))
    }
}

fn mask_v6(a: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        a & (u128::MAX << (128u8.saturating_sub(len)))
    }
}

/// Lower case, without a trailing dot.
#[must_use]
pub fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn valid_id(id: &str) -> bool {
    id.len() <= 64
        && id.strip_prefix("NET-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// `addr[/len]` → (network, len) with zero host bits.
fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (s, None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let len: u8 = match len {
        Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) && l.len() <= 3 => {
            l.parse().ok()?
        }
        Some(_) => return None,
        None => max,
    };
    if len > max {
        return None;
    }
    let ok = match addr {
        IpAddr::V4(a) => mask_v4(u32::from(a), len) == u32::from(a),
        IpAddr::V6(a) => mask_v6(u128::from(a), len) == u128::from(a),
    };
    ok.then_some((addr, len))
}

fn normalize_value(kind: IndicatorKind, v: &str) -> Result<String, &'static str> {
    match kind {
        IndicatorKind::Cidr => {
            let (net, len) = parse_cidr(v).ok_or("invalid prefix (or host bits set)")?;
            let net = match net {
                IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a))),
                IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a))),
            };
            Ok(format!("{net}/{len}"))
        }
        IndicatorKind::Domain | IndicatorKind::DomainSuffix => {
            let n = normalize_name(v);
            let valid = !n.is_empty()
                && n.len() <= 253
                && n.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && l.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                });
            if valid {
                Ok(n)
            } else {
                Err("invalid domain name")
            }
        }
        IndicatorKind::Ja3 => {
            let h = v.to_ascii_lowercase();
            if h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(h)
            } else {
                Err("ja3 must be 32 hex digits")
            }
        }
        IndicatorKind::Ja4 => {
            let f = v.to_ascii_lowercase();
            if valid_ja4(&f) {
                Ok(f)
            } else {
                Err("invalid ja4 fingerprint")
            }
        }
    }
}

/// `[tqd]` + 2 version chars + `[di]` + 2 digits + 2 digits + 2 ALPN chars, `_`, 12 hex, `_`,
/// 12 hex.
fn valid_ja4(f: &str) -> bool {
    let parts: Vec<&str> = f.split('_').collect();
    let [a, b, c] = parts.as_slice() else {
        return false;
    };
    let hex12 = |s: &str| s.len() == 12 && s.bytes().all(|x| x.is_ascii_hexdigit());
    let a = a.as_bytes();
    a.len() == 10
        && matches!(a.first(), Some(b't' | b'q' | b'd'))
        && a.get(1..3)
            .is_some_and(|v| v.iter().all(u8::is_ascii_alphanumeric))
        && matches!(a.get(3), Some(b'd' | b'i'))
        && a.get(4..8)
            .is_some_and(|v| v.iter().all(u8::is_ascii_digit))
        && a.get(8..10)
            .is_some_and(|v| v.iter().all(u8::is_ascii_alphanumeric))
        && hex12(b)
        && hex12(c)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# comment line
cidr 192.0.2.0/24 NET-T-C2 50   # trailing comment
cidr 198.51.100.7 NET-T-HOST 40
cidr 2001:db8::/32 NET-T-V6 45
cidr 0.0.0.0/0 NET-T-ALL 1

domain C2.Example. NET-T-DOM 40
domain-suffix example.net NET-T-ZONE 30
ja3 ADA70206E40642A3E4461F35503241D5 NET-T-JA3 20
ja4 t13d1516h2_8daaf6152771_e5627efa2ab1 NET-T-JA4 25
";

    fn set() -> IndicatorSet {
        let mut s = IndicatorSet::new();
        s.load_str("t.txt", SAMPLE).unwrap();
        s
    }

    fn ids(v: &[&Indicator]) -> Vec<String> {
        v.iter().map(|i| i.id.clone()).collect()
    }

    #[test]
    fn loads_and_counts() {
        let s = set();
        assert_eq!(s.len(), 8);
        let c = s.counts();
        assert_eq!(c[&IndicatorKind::Cidr], 4);
        assert_eq!(c[&IndicatorKind::Ja4], 1);
    }

    #[test]
    fn cidr_matching() {
        let s = set();
        let ip = |x: &str| x.parse::<IpAddr>().unwrap();
        assert_eq!(
            ids(&s.match_ip(ip("192.0.2.200"))),
            ["NET-T-ALL", "NET-T-C2"]
        );
        assert_eq!(ids(&s.match_ip(ip("192.0.3.1"))), ["NET-T-ALL"]);
        assert_eq!(
            ids(&s.match_ip(ip("198.51.100.7"))),
            ["NET-T-ALL", "NET-T-HOST"]
        );
        assert_eq!(ids(&s.match_ip(ip("198.51.100.8"))), ["NET-T-ALL"]);
        // IPv4-mapped IPv6 matches the IPv4 prefixes.
        assert_eq!(
            ids(&s.match_ip(ip("::ffff:192.0.2.1"))),
            ["NET-T-ALL", "NET-T-C2"]
        );
        assert_eq!(ids(&s.match_ip(ip("2001:db8:ffff::1"))), ["NET-T-V6"]);
        assert!(s.match_ip(ip("2001:db9::1")).is_empty());
        // /128 and boundaries.
        let mut t = IndicatorSet::new();
        t.load_str(
            "b",
            "cidr ::1 NET-L 1\ncidr 10.0.0.0/8 NET-A 1\ncidr ::/0 NET-Z 1\n\
             cidr ::ffff:192.0.2.0/120 NET-M 1\n",
        )
        .unwrap();
        assert_eq!(ids(&t.match_ip(ip("::1"))), ["NET-L", "NET-Z"]);
        assert_eq!(ids(&t.match_ip(ip("10.255.255.255"))), ["NET-A", "NET-Z"]);
        assert_eq!(ids(&t.match_ip(ip("11.0.0.0"))), ["NET-Z"]);
        // A mapped IPv6 prefix matches the plain IPv4 address and the mapped form.
        assert_eq!(ids(&t.match_ip(ip("192.0.2.9"))), ["NET-M", "NET-Z"]);
        assert_eq!(ids(&t.match_ip(ip("::ffff:192.0.2.9"))), ["NET-M", "NET-Z"]);
    }

    #[test]
    fn domain_matching() {
        let s = set();
        assert_eq!(ids(&s.match_domain("c2.example")), ["NET-T-DOM"]);
        assert_eq!(ids(&s.match_domain("C2.EXAMPLE.")), ["NET-T-DOM"]);
        assert!(s.match_domain("x.c2.example").is_empty(), "domain is exact");
        assert_eq!(ids(&s.match_domain("example.net")), ["NET-T-ZONE"]);
        assert_eq!(ids(&s.match_domain("a.b.Example.Net")), ["NET-T-ZONE"]);
        assert!(s.match_domain("badexample.net").is_empty());
        assert!(s.match_domain("example.net.evil").is_empty());
        assert!(s.match_domain("net").is_empty());
        assert!(s.match_domain("").is_empty());
    }

    #[test]
    fn fingerprint_matching() {
        let s = set();
        assert_eq!(
            ids(&s.match_fingerprint(IndicatorKind::Ja3, "ada70206e40642a3e4461f35503241d5")),
            ["NET-T-JA3"]
        );
        assert_eq!(
            ids(&s.match_fingerprint(IndicatorKind::Ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1")),
            ["NET-T-JA4"]
        );
        // A JA3 value is not a JA4 hit and vice versa.
        assert!(
            s.match_fingerprint(IndicatorKind::Ja4, "ada70206e40642a3e4461f35503241d5")
                .is_empty()
        );
    }

    #[test]
    fn duplicate_ids_are_reported_once() {
        let mut s = IndicatorSet::new();
        s.load_str("a", "cidr 192.0.2.0/24 NET-X 10\n").unwrap();
        s.load_str(
            "b",
            "cidr 192.0.2.0/25 NET-X 10\ncidr 192.0.2.0/24 NET-Y 10\n",
        )
        .unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(ids(&s.match_ip(ip)), ["NET-X", "NET-Y"]);
    }

    #[test]
    fn malformed_lines_are_rejected_with_their_line() {
        let cases = [
            ("cidr 192.0.2.1/24 NET-A 1", "host bits"),
            ("cidr 192.0.2.0/33 NET-A 1", "invalid prefix"),
            ("cidr 192.0.2.0/ NET-A 1", "invalid prefix"),
            ("cidr 192.0.2.0/+8 NET-A 1", "invalid prefix"),
            ("cidr 300.0.0.0/8 NET-A 1", "invalid prefix"),
            ("cidr 2001:db8::1/32 NET-A 1", "host bits"),
            ("domain bad..name NET-A 1", "invalid domain"),
            ("domain bad/name NET-A 1", "invalid domain"),
            ("domain-suffix . NET-A 1", "invalid domain"),
            ("ja3 1234 NET-A 1", "ja3 must"),
            ("ja3 zz70206e40642a3e4461f35503241d5z NET-A 1", "ja3 must"),
            ("ja4 t13d1516h2_8daaf6152771 NET-A 1", "invalid ja4"),
            (
                "ja4 x13d1516h2_8daaf6152771_e5627efa2ab1 NET-A 1",
                "invalid ja4",
            ),
            (
                "ja4 t13x1516h2_8daaf6152771_e5627efa2ab1 NET-A 1",
                "invalid ja4",
            ),
            ("url http://x NET-A 1", "unknown kind"),
            ("cidr 192.0.2.0/24 net-a 1", "id must"),
            ("cidr 192.0.2.0/24 NET- 1", "id must"),
            ("cidr 192.0.2.0/24 NET-A 0", "score must"),
            ("cidr 192.0.2.0/24 NET-A 61", "score must"),
            ("cidr 192.0.2.0/24 NET-A", "expected"),
            ("cidr 192.0.2.0/24 NET-A 1 extra", "expected"),
        ];
        for (line, want) in cases {
            let mut s = IndicatorSet::new();
            let text = format!("# ok\n{line}\n");
            let e = s.load_str("x.txt", &text).unwrap_err();
            assert_eq!(e.line, 2, "{line}");
            assert!(e.message.contains(want), "{line}: {e}");
            assert!(s.is_empty(), "nothing added on error");
        }
        let mut s = IndicatorSet::new();
        let long = format!("# {}\n", "x".repeat(MAX_LINE));
        assert_eq!(s.load_str("x", &long).unwrap_err().message, "line too long");
    }

    #[test]
    fn load_dir_reads_txt_files_in_order() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("b.txt"), "domain b.example NET-B 5\n").unwrap();
        std::fs::write(dir.join("a.txt"), "domain a.example NET-A 5\n").unwrap();
        std::fs::write(dir.join("ignored.md"), "not a list").unwrap();
        let s = IndicatorSet::load_dir(dir).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s.match_domain("a.example")[0].list, "a.txt");
        std::fs::write(dir.join("c.txt"), "domain\n").unwrap();
        let e = IndicatorSet::load_dir(dir).unwrap_err();
        assert_eq!((e.file.as_str(), e.line), ("c.txt", 1));
    }
}
