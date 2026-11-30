// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Offline ransomware family identification from file names, note names and file markers
//! (P-2, D-152).
//!
//! The database (`rules/ransom/families.toml`, compiled in; extra files can be merged) is our
//! own summary of publicly documented indicators: name patterns of encrypted files and ransom
//! notes, and fixed byte markers that some families write into encrypted files. It contains no
//! ransom-note texts. Decryptor entries are **references only** (links to the No More Ransom
//! portal, whose disclaimer was read before linking: tools are owned and supported by their
//! vendors, used at the user's own risk, and decryption is not guaranteed). Nothing is
//! downloaded or bundled, and identification is a hint, never a promise that files can be
//! decrypted.
//!
//! The database parser treats its input as hostile (size, count and length caps, unknown fields
//! rejected); name patterns are a bounded case-insensitive glob (`*`, `?`). Fuzz target
//! `ransom_families`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The compiled-in database.
pub const BUILTIN: &str = include_str!("../../../../rules/ransom/families.toml");

/// Largest database text.
pub const MAX_DB_BYTES: usize = 256 * 1024;
/// Families per database.
pub const MAX_FAMILIES: usize = 512;
/// Patterns or markers per list.
pub const MAX_PATTERNS: usize = 64;
/// Characters per pattern.
pub const MAX_PATTERN_LEN: usize = 128;
/// Bytes per marker.
pub const MAX_MARKER_LEN: usize = 64;
/// Largest marker offset.
pub const MAX_MARKER_OFFSET: u64 = 1024 * 1024;
/// Characters of a file name that are matched (longer names never match).
pub const MAX_NAME_CHARS: usize = 1024;
/// Example file names kept per family and evidence kind.
pub const MAX_EXAMPLES: usize = 3;

/// The statement shown with every identification result.
pub const DISCLAIMER: &str = "Identification is a hint from file names and markers, not proof. \
Without backups, shadow copies, a flaw in the ransomware or a public decryptor, files encrypted \
with strong cryptography cannot be recovered; OpenAV never promises decryption. Decryptor links \
are references to third-party tools, used at your own risk.";

/// Why a database was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyDbError(pub String);

impl std::fmt::Display for FamilyDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "family database: {}", self.0)
    }
}

impl std::error::Error for FamilyDbError {}

/// A fixed byte marker.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Marker {
    /// Offset from the start (or from the end with `from_end`).
    pub offset: u64,
    /// Counted from the end of the file.
    #[serde(default)]
    pub from_end: bool,
    /// Bytes as lowercase or uppercase hex.
    pub hex: String,
    /// Decoded bytes (filled by the parser).
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// A link to a third-party decryptor or description.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// What the link is.
    pub title: String,
    /// `https://` URL.
    pub url: String,
    /// Conditions and limits (versions covered, date checked).
    pub note: String,
}

/// One family.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Family {
    /// Stable id (`[a-z0-9-]`).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Name patterns of encrypted files.
    #[serde(default)]
    pub encrypted_names: Vec<String>,
    /// Name patterns of ransom notes.
    #[serde(default)]
    pub note_names: Vec<String>,
    /// Markers in encrypted files.
    #[serde(default)]
    pub markers: Vec<Marker>,
    /// Decryptor references (none = no known free decryptor).
    #[serde(default)]
    pub decryptors: Vec<Reference>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DbFile {
    schema: u32,
    #[serde(default)]
    general: Vec<Reference>,
    #[serde(default)]
    family: Vec<Family>,
}

/// A parsed, validated database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FamilyDb {
    /// General references (shown with every result).
    pub general: Vec<Reference>,
    /// Families.
    pub families: Vec<Family>,
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| {
            let t = std::str::from_utf8(c).ok()?;
            u8::from_str_radix(t, 16).ok()
        })
        .collect()
}

fn check_reference(r: &Reference) -> Result<(), FamilyDbError> {
    if !r.url.starts_with("https://") || r.url.len() > 512 || r.url.chars().any(char::is_whitespace)
    {
        return Err(FamilyDbError(format!(
            "reference URL must be https: {}",
            r.url
        )));
    }
    if r.title.is_empty() || r.title.len() > 256 || r.note.len() > 1024 {
        return Err(FamilyDbError("reference title/note length".to_owned()));
    }
    Ok(())
}

fn check_patterns(list: &[String], what: &str) -> Result<(), FamilyDbError> {
    if list.len() > MAX_PATTERNS {
        return Err(FamilyDbError(format!("too many {what} patterns")));
    }
    for p in list {
        if p.is_empty() || p.chars().count() > MAX_PATTERN_LEN || p.chars().all(|c| c == '*') {
            return Err(FamilyDbError(format!("bad {what} pattern {p:?}")));
        }
        if p.contains(['/', '\\']) {
            return Err(FamilyDbError(format!(
                "{what} pattern {p:?} must be a file name"
            )));
        }
    }
    Ok(())
}

impl FamilyDb {
    /// The compiled-in database.
    ///
    /// # Errors
    /// Never for the shipped file (a unit test parses it); the error is kept for safety.
    pub fn builtin() -> Result<Self, FamilyDbError> {
        Self::parse(BUILTIN)
    }

    /// Parses and validates a database.
    ///
    /// # Errors
    /// [`FamilyDbError`] for oversized input, TOML errors, unknown fields, a wrong schema,
    /// duplicate ids or any field outside its limits.
    pub fn parse(text: &str) -> Result<Self, FamilyDbError> {
        if text.len() > MAX_DB_BYTES {
            return Err(FamilyDbError("file too large".to_owned()));
        }
        let file: DbFile = toml::from_str(text).map_err(|e| FamilyDbError(e.to_string()))?;
        if file.schema != 1 {
            return Err(FamilyDbError(format!("unsupported schema {}", file.schema)));
        }
        if file.family.len() > MAX_FAMILIES || file.general.len() > MAX_PATTERNS {
            return Err(FamilyDbError("too many entries".to_owned()));
        }
        for r in &file.general {
            check_reference(r)?;
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut families = file.family;
        for f in &mut families {
            let id_ok = !f.id.is_empty()
                && f.id.len() <= 64
                && f.id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !id_ok || !seen.insert(f.id.clone()) {
                return Err(FamilyDbError(format!("bad or duplicate id {:?}", f.id)));
            }
            if f.name.is_empty() || f.name.len() > 128 {
                return Err(FamilyDbError(format!("{}: bad name", f.id)));
            }
            check_patterns(&f.encrypted_names, "encrypted-name")?;
            check_patterns(&f.note_names, "note-name")?;
            if f.markers.len() > MAX_PATTERNS || f.decryptors.len() > MAX_PATTERNS {
                return Err(FamilyDbError(format!(
                    "{}: too many markers or decryptors",
                    f.id
                )));
            }
            for m in &mut f.markers {
                let bytes = decode_hex(&m.hex)
                    .filter(|b| (4..=MAX_MARKER_LEN).contains(&b.len()))
                    .ok_or_else(|| {
                        FamilyDbError(format!("{}: marker must be 4..=64 hex bytes", f.id))
                    })?;
                if m.offset > MAX_MARKER_OFFSET {
                    return Err(FamilyDbError(format!("{}: marker offset too large", f.id)));
                }
                m.bytes = bytes;
            }
            for r in &f.decryptors {
                check_reference(r)?;
            }
            if f.encrypted_names.is_empty() && f.note_names.is_empty() && f.markers.is_empty() {
                return Err(FamilyDbError(format!("{}: no indicator", f.id)));
            }
        }
        Ok(Self {
            general: file.general,
            families,
        })
    }

    /// Adds the families of `other`; an id present in both is refused.
    ///
    /// # Errors
    /// Duplicate ids or too many families.
    pub fn merge(&mut self, other: Self) -> Result<(), FamilyDbError> {
        for f in &other.families {
            if self.families.iter().any(|g| g.id == f.id) {
                return Err(FamilyDbError(format!("duplicate id {:?}", f.id)));
            }
        }
        if self.families.len().saturating_add(other.families.len()) > MAX_FAMILIES {
            return Err(FamilyDbError("too many families".to_owned()));
        }
        self.families.extend(other.families);
        self.general.extend(other.general);
        Ok(())
    }
}

/// Case-insensitive glob match with `*` (any run) and `?` (one character). Linear-time in the
/// usual case, `O(name × pattern)` at worst; both lengths are capped.
#[must_use]
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let n: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
    if p.len() > MAX_PATTERN_LEN.saturating_mul(2) || n.len() > MAX_NAME_CHARS {
        return false;
    }
    let (mut pi, mut ni) = (0_usize, 0_usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ni));
                pi = pi.saturating_add(1);
            }
            Some(c) if *c == '?' || Some(c) == n.get(ni) => {
                pi = pi.saturating_add(1);
                ni = ni.saturating_add(1);
            }
            _ => match star {
                Some((sp, sn)) => {
                    pi = sp.saturating_add(1);
                    ni = sn.saturating_add(1);
                    star = Some((sp, ni));
                }
                None => return false,
            },
        }
    }
    p.get(pi..)
        .is_some_and(|rest| rest.iter().all(|c| *c == '*'))
}

/// Kind of evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// An encrypted-file name pattern matched.
    EncryptedName,
    /// A ransom-note name pattern matched.
    NoteName,
    /// A byte marker matched.
    Marker,
}

/// Evidence of one kind for one family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// Kind.
    pub kind: EvidenceKind,
    /// Files that matched.
    pub files: u64,
    /// Up to [`MAX_EXAMPLES`] example names.
    pub examples: Vec<String>,
}

/// A candidate family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    /// Family id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Distinct evidence kinds seen (1–3; more kinds = stronger hint).
    pub strength: usize,
    /// The evidence.
    pub evidence: Vec<Evidence>,
    /// Decryptor references (empty = none known to the database).
    pub decryptors: Vec<Reference>,
}

/// Collects evidence over many files.
#[derive(Debug)]
pub struct Identifier<'a> {
    db: &'a FamilyDb,
    seen: BTreeMap<(usize, EvidenceKind), Evidence>,
}

impl<'a> Identifier<'a> {
    /// Starts an identification over `db`.
    #[must_use]
    pub fn new(db: &'a FamilyDb) -> Self {
        Self {
            db,
            seen: BTreeMap::new(),
        }
    }

    fn add(&mut self, fam: usize, kind: EvidenceKind, name: &str) {
        let e = self.seen.entry((fam, kind)).or_insert_with(|| Evidence {
            kind,
            files: 0,
            examples: Vec::new(),
        });
        e.files = e.files.saturating_add(1);
        if e.examples.len() < MAX_EXAMPLES {
            e.examples.push(name.chars().take(MAX_NAME_CHARS).collect());
        }
    }

    /// Looks at one file name (the last path component).
    pub fn observe_name(&mut self, name: &str) {
        for (i, f) in self.db.families.iter().enumerate() {
            if f.encrypted_names.iter().any(|p| glob_match(p, name)) {
                self.add(i, EvidenceKind::EncryptedName, name);
            }
            if f.note_names.iter().any(|p| glob_match(p, name)) {
                self.add(i, EvidenceKind::NoteName, name);
            }
        }
    }

    /// Looks for markers in one file: `head` is its first bytes, `tail` its last bytes and
    /// `len` its size (a marker outside what was read does not match).
    pub fn observe_content(&mut self, name: &str, head: &[u8], tail: &[u8], len: u64) {
        for (i, f) in self.db.families.iter().enumerate() {
            let hit = f.markers.iter().any(|m| marker_matches(m, head, tail, len));
            if hit {
                self.add(i, EvidenceKind::Marker, name);
            }
        }
    }

    /// The candidates, strongest first (then by matched files, then id).
    #[must_use]
    pub fn finish(self) -> Vec<Candidate> {
        let mut by_family: BTreeMap<usize, Vec<Evidence>> = BTreeMap::new();
        for ((fam, _), e) in self.seen {
            by_family.entry(fam).or_default().push(e);
        }
        let mut out: Vec<Candidate> = by_family
            .into_iter()
            .filter_map(|(i, evidence)| {
                let f = self.db.families.get(i)?;
                Some(Candidate {
                    id: f.id.clone(),
                    name: f.name.clone(),
                    strength: evidence.len(),
                    evidence,
                    decryptors: f.decryptors.clone(),
                })
            })
            .collect();
        let files = |c: &Candidate| {
            c.evidence
                .iter()
                .map(|e| e.files)
                .fold(0_u64, u64::saturating_add)
        };
        out.sort_by(|a, b| {
            b.strength
                .cmp(&a.strength)
                .then(files(b).cmp(&files(a)))
                .then(a.id.cmp(&b.id))
        });
        out
    }
}

/// Bytes read from each end of a file for marker checks.
#[must_use]
pub fn marker_window(db: &FamilyDb) -> u64 {
    db.families
        .iter()
        .flat_map(|f| f.markers.iter())
        .map(|m| {
            m.offset
                .saturating_add(u64::try_from(m.bytes.len()).unwrap_or(u64::MAX))
        })
        .max()
        .unwrap_or(0)
}

fn marker_matches(m: &Marker, head: &[u8], tail: &[u8], len: u64) -> bool {
    let Ok(mlen) = u64::try_from(m.bytes.len()) else {
        return false;
    };
    if m.from_end {
        // `offset` = bytes from the marker's start to the end of the file.
        if m.offset < mlen || m.offset > len {
            return false;
        }
        let Ok(tl) = u64::try_from(tail.len()) else {
            return false;
        };
        let Some(start) = tl.checked_sub(m.offset) else {
            return false;
        };
        let (Ok(s), Ok(l)) = (usize::try_from(start), usize::try_from(mlen)) else {
            return false;
        };
        tail.get(s..s.saturating_add(l)) == Some(m.bytes.as_slice())
    } else {
        let (Ok(s), Ok(l)) = (usize::try_from(m.offset), usize::try_from(mlen)) else {
            return false;
        };
        m.offset.saturating_add(mlen) <= len
            && head.get(s..s.saturating_add(l)) == Some(m.bytes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_database_parses() {
        let db = FamilyDb::builtin().unwrap();
        assert!(db.families.len() >= 5);
        assert!(!db.general.is_empty());
        for f in &db.families {
            for d in &f.decryptors {
                assert!(
                    d.url.starts_with("https://www.nomoreransom.org/"),
                    "{}",
                    d.url
                );
            }
        }
    }

    #[test]
    fn glob_semantics() {
        assert!(glob_match("*.wncry", "Report.DOCX.WNCRY"));
        assert!(!glob_match("*.wncry", "report.wncry.bak"));
        assert!(glob_match(
            "*.id-????????.[*].*",
            "a.jpg.id-1A2B3C4D.[x@y.z].dharma"
        ));
        assert!(!glob_match(
            "*.id-????????.[*].*",
            "a.jpg.id-1A2B3C.[x@y.z].dharma"
        ));
        assert!(glob_match("info.hta", "INFO.HTA"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
        // Pathological pattern stays fast and bounded.
        let name = "a".repeat(MAX_NAME_CHARS);
        assert!(!glob_match("*a*a*a*a*a*a*a*a*a*a*b", &name));
        assert!(!glob_match("*", &"a".repeat(MAX_NAME_CHARS + 1)));
    }

    #[test]
    fn identifies_from_names_and_markers() {
        let db = FamilyDb::builtin().unwrap();
        let mut id = Identifier::new(&db);
        id.observe_name("holiday.jpg.WNCRY");
        id.observe_name("@Please_Read_Me@.txt");
        let mut head = b"WANACRY!".to_vec();
        head.extend([0_u8; 100]);
        id.observe_content("holiday.jpg.WNCRY", &head, &head, 108);
        id.observe_name("unrelated.txt");
        let c = id.finish();
        assert_eq!(c.first().map(|c| c.id.as_str()), Some("wannacry"));
        assert_eq!(c.first().map(|c| c.strength), Some(3));
    }

    #[test]
    fn markers_respect_file_length_and_end() {
        let m = Marker {
            offset: 6,
            from_end: true,
            hex: String::new(),
            bytes: b"ABCD".to_vec(),
        };
        let tail = b"xxABCDyy";
        assert!(marker_matches(&m, b"", tail, 8));
        assert!(
            !marker_matches(&m, b"", tail, 5),
            "file shorter than offset"
        );
        let m = Marker {
            offset: 2,
            from_end: false,
            hex: String::new(),
            bytes: b"ABCD".to_vec(),
        };
        assert!(marker_matches(&m, b"xxABCD", b"", 6));
        assert!(!marker_matches(&m, b"xxABCD", b"", 5));
    }

    #[test]
    fn rejects_bad_databases() {
        for bad in [
            "schema = 2",
            "schema = 1\nunknown = 1",
            "schema = 1\n[[family]]\nid = \"A\"\nname = \"x\"\nnote_names = [\"n.txt\"]",
            "schema = 1\n[[family]]\nid = \"a\"\nname = \"x\"",
            "schema = 1\n[[family]]\nid = \"a\"\nname = \"x\"\nnote_names = [\"*\"]",
            "schema = 1\n[[family]]\nid = \"a\"\nname = \"x\"\nnote_names = [\"d/n.txt\"]",
            "schema = 1\n[[family]]\nid = \"a\"\nname = \"x\"\n[[family.markers]]\noffset = 0\nhex = \"ab\"",
            "schema = 1\n[[general]]\ntitle = \"t\"\nurl = \"http://x\"\nnote = \"\"",
            "schema = 1\n[[family]]\nid = \"a\"\nname = \"x\"\nnote_names = [\"n\"]\n[[family]]\nid = \"a\"\nname = \"y\"\nnote_names = [\"m\"]",
        ] {
            assert!(FamilyDb::parse(bad).is_err(), "{bad}");
        }
        assert!(FamilyDb::parse(&"#".repeat(MAX_DB_BYTES + 1)).is_err());
    }
}
