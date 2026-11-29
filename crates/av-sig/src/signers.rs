// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Signer lists (H-5, D-64): certificates that are `trusted`, `pua` (potentially unwanted
//! software) or `revoked-malicious` (stolen or abused code-signing certificates), matched by the
//! SHA-256 thumbprint of the signer certificate's DER bytes — never by name, issuer or serial,
//! which anybody can copy into a self-made certificate.
//!
//! The list format is TOML (schema in `docs/RULES.md` §4). The bundled list
//! (`rules/signers/signers.toml`) is compiled in ([`SignerList::bundled`]); embedders may add
//! a list file ([`SignerList::merge`]). [`SignerList::parse`] treats its input as hostile: it is
//! bounded and rejects the whole list on the first problem, as the hash database does.
//!
//! [`signature_signals`] turns the pure inspection result, the optional OS trust decision and a
//! list into signals and the OS part of the reputation:
//!
//! | Id | Source | Direction / confidence / score | Condition |
//! |---|---|---|---|
//! | [`SIG_SIGNER_BLOCKLIST`] | `SignerList` (decisive) | Malicious / 100 / 100 | a `revoked-malicious` thumbprint whose signature **binds** the file |
//! | [`SIG_SIGNER_BLOCKLIST_CLAIMED`] | `Signature` | Suspicious / 70 / 40 | a `revoked-malicious` thumbprint whose signature does not bind the file |
//! | [`SIG_SIGNER_PUA`] | `Signature` | Suspicious / 80 / 40 | a `pua` thumbprint whose signature binds the file |
//! | [`SIG_SIGNER_TRUSTED`] | `Signature` | Info | the OS verified the signature and its signer is `trusted` |
//!
//! A signature **binds** the file to a certificate when the OS verified it with that signer
//! (`OsTrust::Signed`), when the OS rejected it only for the certificate's status
//! ([`crate::is_certificate_status`], e.g. revoked or expired), or when the pure inspection
//! found that certificate as the signer of a signature whose own digest matches the file. The
//! pure path does not verify the signature value, so a pure block-list hit means "this file
//! carries a signature by that certificate over exactly these bytes"; forging it can only get
//! the forger's own file detected. `trusted` needs the OS: an unverified signature can be forged.
//!
//! When several different certificates in a signature match its signer identifier (a decoy
//! with the real signer's issuer and serial number, or SubjectKeyIdentifier;
//! [`crate::SignerMeta::ambiguous_cert_sha256`], audit finding L-2, D-92), every one of them is
//! checked against the list: any `pua` / `revoked-malicious` hit flags the object (no trust, no
//! reputation), but none counts as bound on the pure path — a block-list hit there is
//! `SIG-SIGNER-BLOCKLIST-CLAIMED`; the OS result, which names the verified signer, stays
//! decisive.

use std::collections::BTreeSet;

use av_core::{ReputationBasis, Signal, SignalSource};
use serde::Deserialize;

use crate::pure::{SigInfo, sanitize};
use crate::signals::{OsTrust, TRUST_E_BAD_DIGEST, is_certificate_status, to_signals_inner};

/// Exact SHA-256 thumbprint of a `revoked-malicious` signer whose signature binds the file
/// (decisive, source `SignerList`).
pub const SIG_SIGNER_BLOCKLIST: &str = "SIG-SIGNER-BLOCKLIST";
/// A `revoked-malicious` signer certificate is present, but its signature does not bind the
/// file (digest mismatch or not checked).
pub const SIG_SIGNER_BLOCKLIST_CLAIMED: &str = "SIG-SIGNER-BLOCKLIST-CLAIMED";
/// A `pua` signer whose signature binds the file.
pub const SIG_SIGNER_PUA: &str = "SIG-SIGNER-PUA";
/// The OS verified the signature and the signer is on the `trusted` list (informational; the
/// allow source of H-1, no score effect).
pub const SIG_SIGNER_TRUSTED: &str = "SIG-SIGNER-TRUSTED";

/// The only signer list schema version understood.
pub const SIGNER_LIST_SCHEMA: u32 = 1;
/// Largest signer list accepted, in bytes.
pub const MAX_SIGNER_LIST_BYTES: usize = 1024 * 1024;
/// Most entries one list (or all merged lists together) may hold.
pub const MAX_SIGNER_ENTRIES: usize = 10_000;
/// Longest text field, in characters.
pub const MAX_SIGNER_FIELD_CHARS: usize = 256;
/// Longest entry id, in characters.
const MAX_ID_CHARS: usize = 64;

/// MITRE ATT&CK: Subvert Trust Controls — Code Signing.
const ATTACK_CODE_SIGNING: &str = "T1553.002";

/// The bundled list (compiled in, D-64; signed updates arrive in Phase 9).
const BUNDLED: &str = include_str!("../../../rules/signers/signers.toml");

/// Category of a signer list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignerCategory {
    /// Vouched-for signer: with an OS-verified signature, [`SIG_SIGNER_TRUSTED`] and the
    /// `trusted_signer` reputation basis. Never lowers a score.
    Trusted,
    /// Potentially unwanted software publisher: [`SIG_SIGNER_PUA`] (Suspicious).
    Pua,
    /// Stolen or abused certificate: [`SIG_SIGNER_BLOCKLIST`] (Malicious, decisive).
    RevokedMalicious,
}

impl SignerCategory {
    /// The list spelling: `trusted`, `pua`, `revoked-malicious`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Pua => "pua",
            Self::RevokedMalicious => "revoked-malicious",
        }
    }
}

/// A calendar date (`YYYY-MM-DD`, proleptic Gregorian, 1970–9999).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

impl Date {
    /// Parses `YYYY-MM-DD` (exactly ten characters, a real calendar day, year 1970–9999).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
            return None;
        }
        let number = |range: std::ops::Range<usize>| -> Option<u16> {
            let digits = text.get(range)?;
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            digits.parse().ok()
        };
        let year = number(0..4)?;
        let month = u8::try_from(number(5..7)?).ok()?;
        let day = u8::try_from(number(8..10)?).ok()?;
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        ((1970..=9999).contains(&year) && (1..=days_in_month).contains(&day)).then_some(Self {
            year,
            month,
            day,
        })
    }

    /// Seconds since the Unix epoch at 00:00:00 UTC of this day.
    #[must_use]
    // A validated date has year 1970..=9999, month 1..=12 and day 1..=31, so every
    // intermediate value is far inside `i64` (the result is below 2.6e11).
    #[allow(clippy::arithmetic_side_effects)]
    pub fn unix_start(self) -> i64 {
        // Howard Hinnant's days_from_civil; all values are small and positive here.
        let year = i64::from(self.year) - i64::from(self.month <= 2);
        let era = year.div_euclid(400);
        let year_of_era = year - era * 400;
        let month = i64::from(self.month);
        let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5
            + i64::from(self.day)
            - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        (era * 146_097 + day_of_era - 719_468) * 86_400
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// One validated signer list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerEntry {
    /// Unique id (`SL-0001`).
    pub id: String,
    /// Category.
    pub category: SignerCategory,
    /// SHA-256 of the leaf (signer) certificate's DER bytes: the only matching key.
    pub sha256: [u8; 32],
    /// SHA-1 thumbprint as Windows shows it (lower-case hex). Documentation only; never
    /// matched (T-35).
    pub sha1: Option<String>,
    /// Subject (documentation only).
    pub subject: Option<String>,
    /// Issuer (documentation only).
    pub issuer: Option<String>,
    /// Serial number, lower-case hex (documentation only).
    pub serial: Option<String>,
    /// Why the entry exists; mandatory for `pua` and `revoked-malicious`.
    pub reason: Option<String>,
    /// Where the listing is documented.
    pub reference: Option<String>,
    /// When the entry was added.
    pub added: Option<Date>,
    /// `pua` / `revoked-malicious` only: the entry does not apply to a signature whose
    /// trustworthy signing time (an OS-verified counter-signature timestamp) is earlier than
    /// this day (00:00 UTC). Without a trustworthy time the entry always applies (D-64, §6.6).
    pub not_before: Option<Date>,
}

/// Why a signer list was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerListError {
    /// 1-based index of the offending `[[signer]]` entry, if the problem is in one.
    pub entry: Option<usize>,
    /// What is wrong (sanitized: no control characters, bounded).
    pub message: String,
}

impl SignerListError {
    fn file(message: impl AsRef<str>) -> Self {
        Self {
            entry: None,
            message: sanitize(message.as_ref()),
        }
    }

    fn entry(index: usize, message: impl AsRef<str>) -> Self {
        Self {
            entry: Some(index.saturating_add(1)),
            message: sanitize(message.as_ref()),
        }
    }
}

impl std::fmt::Display for SignerListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.entry {
            Some(n) => write!(f, "signer list entry {n}: {}", self.message),
            None => write!(f, "signer list: {}", self.message),
        }
    }
}

impl std::error::Error for SignerListError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    schema: u32,
    #[serde(default)]
    signer: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    id: String,
    category: SignerCategory,
    sha256: String,
    sha1: Option<String>,
    subject: Option<String>,
    issuer: Option<String>,
    serial: Option<String>,
    reason: Option<String>,
    reference: Option<String>,
    added: Option<String>,
    not_before: Option<String>,
}

/// A validated set of signer entries with a sorted thumbprint index (binary search).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerList {
    entries: Vec<SignerEntry>,
    /// (thumbprint, index into `entries`), sorted by thumbprint; thumbprints are unique.
    index: Vec<([u8; 32], usize)>,
}

impl SignerList {
    /// An empty list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The bundled list `rules/signers/signers.toml` (compiled in).
    ///
    /// # Errors
    /// If the bundled file is invalid (a unit test guarantees it is not).
    pub fn bundled() -> Result<Self, SignerListError> {
        Self::parse(BUNDLED)
    }

    /// Parses and validates a signer list (TOML, `docs/RULES.md` §4). The input is hostile:
    /// at most [`MAX_SIGNER_LIST_BYTES`] bytes and [`MAX_SIGNER_ENTRIES`] entries, unknown keys
    /// rejected, text fields at most [`MAX_SIGNER_FIELD_CHARS`] characters without control or
    /// bidirectional-format characters, unique ids and unique thumbprints (across categories),
    /// `reason` mandatory for `pua` / `revoked-malicious`. The whole list is rejected on the
    /// first problem: a partially loaded list would silently weaken detection.
    ///
    /// # Errors
    /// The first problem found.
    pub fn parse(text: &str) -> Result<Self, SignerListError> {
        if text.len() > MAX_SIGNER_LIST_BYTES {
            return Err(SignerListError::file(format!(
                "larger than {MAX_SIGNER_LIST_BYTES} bytes"
            )));
        }
        let raw: RawList = toml::from_str(text).map_err(|e| {
            let line = e.span().map(|span| {
                text.get(..span.start)
                    .map_or(0, |before| before.bytes().filter(|&b| b == b'\n').count())
                    .saturating_add(1)
            });
            SignerListError::file(match line {
                Some(line) => format!("line {line}: {}", e.message()),
                None => e.message().to_owned(),
            })
        })?;
        Self::from_raw(raw)
    }

    /// Validates a deserialized list. The entry cap is checked here as well as in
    /// [`SignerList::merge`]: at roughly 100 bytes per minimal entry, the byte cap alone already
    /// keeps a single file just below it.
    fn from_raw(raw: RawList) -> Result<Self, SignerListError> {
        if raw.schema != SIGNER_LIST_SCHEMA {
            return Err(SignerListError::file(format!(
                "unsupported schema {} (expected {SIGNER_LIST_SCHEMA})",
                raw.schema
            )));
        }
        if raw.signer.len() > MAX_SIGNER_ENTRIES {
            return Err(SignerListError::file(format!(
                "more than {MAX_SIGNER_ENTRIES} entries"
            )));
        }
        let entries = raw
            .signer
            .into_iter()
            .enumerate()
            .map(|(i, entry)| validate(entry).map_err(|m| SignerListError::entry(i, m)))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_entries(entries).map_err(|(i, m)| SignerListError::entry(i, m))
    }

    /// Adds every entry of `other` (an additional list file). Ids and thumbprints must stay
    /// unique across both lists, and the total stays within [`MAX_SIGNER_ENTRIES`].
    ///
    /// # Errors
    /// The first conflicting entry; `self` is then unchanged.
    pub fn merge(&mut self, other: Self) -> Result<(), SignerListError> {
        if self.entries.len().saturating_add(other.entries.len()) > MAX_SIGNER_ENTRIES {
            return Err(SignerListError::file(format!(
                "more than {MAX_SIGNER_ENTRIES} entries in all lists together"
            )));
        }
        let offset = self.entries.len();
        let mut entries = self.entries.clone();
        entries.extend(other.entries);
        // `self` is valid on its own, so every conflict involves an entry of `other`.
        let merged = Self::from_entries(entries)
            .map_err(|(i, m)| SignerListError::entry(i.saturating_sub(offset), m))?;
        *self = merged;
        Ok(())
    }

    /// Builds the index; ids and thumbprints must be unique. On a conflict returns the index
    /// of the later of the two entries (the earliest such index over all conflicts) and the
    /// message. O(n log n): a hash set for the ids, one sort for the thumbprints.
    fn from_entries(entries: Vec<SignerEntry>) -> Result<Self, (usize, String)> {
        let mut first_problem: Option<(usize, String)> = None;
        let mut note = |at: usize, message: String| {
            if first_problem.as_ref().is_none_or(|(i, _)| at < *i) {
                first_problem = Some((at, message));
            }
        };
        let mut ids = std::collections::HashSet::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            if !ids.insert(entry.id.as_str()) {
                note(i, format!("duplicate id {}", entry.id));
            }
        }
        let mut index: Vec<([u8; 32], usize)> = entries
            .iter()
            .enumerate()
            .map(|(i, entry)| (entry.sha256, i))
            .collect();
        index.sort_unstable();
        for pair in index.windows(2) {
            if let [(a, first), (b, later)] = pair
                && a == b
            {
                let other = entries.get(*first).map_or("?", |e| e.id.as_str());
                note(
                    *later,
                    format!("duplicate sha256 {} (already listed as {other})", hex(b)),
                );
            }
        }
        match first_problem {
            Some(problem) => Err(problem),
            None => Ok(Self { entries, index }),
        }
    }

    /// The entry for a certificate thumbprint.
    #[must_use]
    pub fn lookup(&self, sha256: &[u8; 32]) -> Option<&SignerEntry> {
        let at = self.index.binary_search_by(|(t, _)| t.cmp(sha256)).ok()?;
        self.index.get(at).and_then(|(_, i)| self.entries.get(*i))
    }

    /// The entry for a thumbprint given as 64 hex characters (any case).
    #[must_use]
    pub fn lookup_hex(&self, sha256_hex: &str) -> Option<&SignerEntry> {
        self.lookup(&parse_hex::<32>(sha256_hex)?)
    }

    /// All entries in list order.
    #[must_use]
    pub fn entries(&self) -> &[SignerEntry] {
        &self.entries
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// In-process identity of the list (D-86): SHA-256 over the entry count and the `Debug`
    /// rendering of every entry in list order (every field, length-prefixed). Equal for lists
    /// with the same entries in the same order; compared only within one process (verdict
    /// caches), never stored.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"av-sig signer list v1\0");
        h.update((self.entries.len() as u64).to_le_bytes());
        for entry in &self.entries {
            let text = format!("{entry:?}");
            h.update((text.len() as u64).to_le_bytes());
            h.update(text.as_bytes());
        }
        h.finalize().into()
    }

    /// Number of entries of `category`.
    #[must_use]
    pub fn count(&self, category: SignerCategory) -> usize {
        self.entries
            .iter()
            .filter(|e| e.category == category)
            .count()
    }
}

/// Checks one raw entry and converts it.
fn validate(raw: RawEntry) -> Result<SignerEntry, String> {
    let id = text("id", raw.id)?;
    if id.is_empty()
        || id.chars().count() > MAX_ID_CHARS
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "id must be 1-{MAX_ID_CHARS} characters of A-Z, a-z, 0-9, '-', '_', '.'"
        ));
    }
    let sha256 = parse_hex::<32>(&raw.sha256)
        .ok_or_else(|| format!("{id}: sha256 must be exactly 64 hexadecimal characters"))?;
    let sha1 = optional(raw.sha1, "sha1")?
        .map(|s| {
            parse_hex::<20>(&s)
                .map(|bytes| hex(&bytes))
                .ok_or_else(|| format!("{id}: sha1 must be exactly 40 hexadecimal characters"))
        })
        .transpose()?;
    let serial = optional(raw.serial, "serial")?
        .map(|s| {
            let ok = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
            if ok {
                Ok(s.to_ascii_lowercase())
            } else {
                Err(format!("{id}: serial must be 1-64 hexadecimal characters"))
            }
        })
        .transpose()?;
    let date = |value: Option<String>, name: &str| -> Result<Option<Date>, String> {
        optional(value, name)?
            .map(|s| {
                Date::parse(&s).ok_or_else(|| format!("{id}: {name} must be a date YYYY-MM-DD"))
            })
            .transpose()
    };
    let added = date(raw.added, "added")?;
    let not_before = date(raw.not_before, "not_before")?;
    let reason = optional(raw.reason, "reason")?.filter(|r| !r.trim().is_empty());
    match raw.category {
        SignerCategory::Pua | SignerCategory::RevokedMalicious if reason.is_none() => {
            return Err(format!(
                "{id}: reason is mandatory for category {}",
                raw.category.as_str()
            ));
        }
        SignerCategory::Trusted if not_before.is_some() => {
            return Err(format!(
                "{id}: not_before applies only to pua and revoked-malicious entries"
            ));
        }
        _ => {}
    }
    Ok(SignerEntry {
        id,
        category: raw.category,
        sha256,
        sha1,
        subject: optional(raw.subject, "subject")?,
        issuer: optional(raw.issuer, "issuer")?,
        serial,
        reason,
        reference: optional(raw.reference, "reference")?,
        added,
        not_before,
    })
}

/// A text field: at most [`MAX_SIGNER_FIELD_CHARS`] characters, no control or
/// bidirectional-format characters.
fn text(name: &str, value: String) -> Result<String, String> {
    if value.chars().count() > MAX_SIGNER_FIELD_CHARS {
        return Err(format!(
            "{name} is longer than {MAX_SIGNER_FIELD_CHARS} characters"
        ));
    }
    let bad = value.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    });
    if bad {
        return Err(format!(
            "{name} contains control or bidirectional formatting characters"
        ));
    }
    Ok(value)
}

fn optional(value: Option<String>, name: &str) -> Result<Option<String>, String> {
    value.map(|v| text(name, v)).transpose()
}

/// Exactly `2 * N` hex characters (any case) as bytes.
fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let digit = |b: u8| {
            char::from(b)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        };
        let (hi, lo) = match pair {
            [h, l] => (digit(*h)?, digit(*l)?),
            _ => return None,
        };
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// One signer list entry that matched a certificate of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerHit {
    /// The entry's id.
    pub id: String,
    /// The entry's category.
    pub category: SignerCategory,
    /// The matched thumbprint (lower-case hex).
    pub sha256: String,
    /// Whether a signature by that certificate binds the file (see the module docs).
    pub bound: bool,
    /// The entry did not apply: its `not_before` is later than the OS-verified signing time.
    pub exempt: bool,
}

/// Result of [`signer_signals`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerOutcome {
    /// `SIG-SIGNER-*` signals.
    pub signals: Vec<Signal>,
    /// Id of the `trusted` entry behind [`SIG_SIGNER_TRUSTED`], if it was emitted.
    pub trusted: Option<String>,
    /// A `pua` or `revoked-malicious` entry applies to a certificate of the file (bound or
    /// not): the OS signature must not count as benign (K-2) and the reputation is `Unknown`.
    pub flagged: bool,
    /// Every matched entry (for calibration output), in the order found.
    pub hits: Vec<SignerHit>,
}

/// A certificate thumbprint found in the file's signature data or in the OS result.
struct Candidate {
    sha256: [u8; 32],
    /// The OS verified a signature by it (or rejected one only for its certificate status).
    os_bound: bool,
    /// The OS verdict about this certificate carries a verified signing time.
    os_time: Option<i64>,
    /// A pure-inspected signature by it has a matching digest.
    pure_bound: bool,
}

fn candidates(info: &SigInfo, trust: Option<&OsTrust>) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    let mut add = |sha256: [u8; 32], os_bound: bool, os_time: Option<i64>, pure_bound: bool| {
        if let Some(c) = out.iter_mut().find(|c| c.sha256 == sha256) {
            c.os_bound |= os_bound;
            c.os_time = c.os_time.or(os_time);
            c.pure_bound |= pure_bound;
        } else {
            out.push(Candidate {
                sha256,
                os_bound,
                os_time,
                pure_bound,
            });
        }
    };
    match trust {
        Some(OsTrust::Signed {
            thumbprint_sha256: Some(t),
            timestamp_unix,
            ..
        }) => {
            if let Some(t) = parse_hex::<32>(t) {
                add(t, true, *timestamp_unix, false);
            }
        }
        Some(OsTrust::Invalid {
            hresult,
            thumbprint_sha256: Some(t),
            timestamp_unix,
        }) => {
            if let Some(t) = parse_hex::<32>(t) {
                let binds = *hresult != TRUST_E_BAD_DIGEST && is_certificate_status(*hresult);
                add(t, binds, timestamp_unix.filter(|_| binds), false);
            }
        }
        _ => {}
    }
    if info.present {
        for signer in &info.signers {
            if let Some(t) = signer.cert_sha256.as_deref().and_then(parse_hex::<32>) {
                add(t, false, None, signer.digest_match == Some(true));
            }
            // L-2 (D-92): several certificates match the signer identifier; each is checked,
            // none is bound (the pure path cannot tell which one signed).
            for t in signer
                .ambiguous_cert_sha256
                .iter()
                .filter_map(|t| parse_hex::<32>(t))
            {
                add(t, false, None, false);
            }
        }
    }
    out
}

/// Signer-list signals for one object (see the module docs for the table and the binding
/// rule). Block-list and PUA checks cover every certificate the file's signatures name and the
/// OS result; `trusted` applies only to the OS-verified primary signer and only when no `pua` /
/// `revoked-malicious` entry applies. With an empty list nothing is emitted.
#[must_use]
pub fn signer_signals(info: &SigInfo, trust: Option<&OsTrust>, list: &SignerList) -> SignerOutcome {
    let mut out = SignerOutcome::default();
    if list.is_empty() {
        return out;
    }
    let mut seen = BTreeSet::new();
    let mut trusted: Option<&SignerEntry> = None;
    for c in candidates(info, trust) {
        let Some(entry) = list.lookup(&c.sha256) else {
            continue;
        };
        if !seen.insert(entry.id.as_str()) {
            continue;
        }
        let bound = c.os_bound || c.pure_bound;
        let exempt = entry
            .not_before
            .zip(c.os_time)
            .is_some_and(|(day, signed_at)| signed_at < day.unix_start());
        out.hits.push(SignerHit {
            id: entry.id.clone(),
            category: entry.category,
            sha256: hex(&c.sha256),
            bound,
            exempt,
        });
        if exempt {
            continue;
        }
        let how = if c.os_bound && matches!(trust, Some(OsTrust::Signed { .. })) {
            "verified by the OS"
        } else if c.os_bound {
            "the OS rejected only the certificate's status"
        } else if c.pure_bound {
            "its digest matches the file"
        } else {
            "it does not match the file or was not checked"
        };
        let about = describe(entry, &c.sha256, how);
        match entry.category {
            SignerCategory::RevokedMalicious => {
                out.flagged = true;
                out.signals.push(if bound {
                    Signal::malicious(
                        SignalSource::SignerList,
                        100,
                        100,
                        SIG_SIGNER_BLOCKLIST,
                        format!(
                            "signed with a block-listed (revoked-malicious) certificate: {about}"
                        ),
                    )
                    .with_attack([ATTACK_CODE_SIGNING])
                } else {
                    Signal::suspicious(
                        SignalSource::Signature,
                        70,
                        40,
                        SIG_SIGNER_BLOCKLIST_CLAIMED,
                        format!(
                            "carries a signature naming a block-listed (revoked-malicious) \
                             certificate that does not bind the file: {about}"
                        ),
                    )
                    .with_attack([ATTACK_CODE_SIGNING])
                });
            }
            SignerCategory::Pua => {
                out.flagged = true;
                if bound {
                    out.signals.push(Signal::suspicious(
                        SignalSource::Signature,
                        80,
                        40,
                        SIG_SIGNER_PUA,
                        format!("signed by a potentially unwanted software publisher: {about}"),
                    ));
                }
            }
            SignerCategory::Trusted => {
                if c.os_bound && matches!(trust, Some(OsTrust::Signed { .. })) && trusted.is_none()
                {
                    trusted = Some(entry);
                }
            }
        }
    }
    if !out.flagged
        && let Some(entry) = trusted
    {
        out.trusted = Some(entry.id.clone());
        out.signals.push(Signal::info(
            SignalSource::Signature,
            SIG_SIGNER_TRUSTED,
            format!(
                "OS-verified signature by a trusted signer: {}",
                describe(entry, &entry.sha256, "verified by the OS")
            ),
        ));
    }
    out
}

fn describe(entry: &SignerEntry, sha256: &[u8; 32], how: &str) -> String {
    let mut s = format!("{} ({}", entry.id, entry.category.as_str());
    if let Some(subject) = &entry.subject {
        s.push_str(", ");
        s.push_str(&sanitize(subject));
    }
    s.push_str(&format!("), certificate SHA-256 {}, {how}", hex(sha256)));
    if let Some(reason) = &entry.reason {
        s.push_str(": ");
        s.push_str(&sanitize(reason));
    }
    s
}

/// Everything the signature layer says about one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureOutcome {
    /// All `SIG-*` signals: [`crate::to_signals`] (without `SIG-VALID*` when a `pua` /
    /// `revoked-malicious` entry applies, K-2) followed by the signer-list signals.
    pub signals: Vec<Signal>,
    /// The signature's contribution to the reputation (D-64): `TrustedSigner` or `OsSignature`
    /// for an OS-verified signature (`OsTrust::Signed`) to which no `pua` /
    /// `revoked-malicious` entry applies, otherwise `None`. A clean-hash hit is the caller's.
    pub reputation_basis: Option<ReputationBasis>,
    /// The signer-list part.
    pub signer: SignerOutcome,
}

/// [`crate::to_signals`] and [`signer_signals`] combined, plus the reputation basis. Never
/// produces a Benign signal or a reputation from the pure path alone.
#[must_use]
pub fn signature_signals(
    info: &SigInfo,
    trust: Option<&OsTrust>,
    list: &SignerList,
) -> SignatureOutcome {
    let signer = signer_signals(info, trust, list);
    let mut signals = to_signals_inner(info, trust, signer.flagged);
    signals.extend(signer.signals.iter().cloned());
    let reputation_basis = match trust {
        Some(OsTrust::Signed { .. }) if !signer.flagged => Some(if signer.trusted.is_some() {
            ReputationBasis::TrustedSigner
        } else {
            ReputationBasis::OsSignature
        }),
        _ => None,
    };
    SignatureOutcome {
        signals,
        reputation_basis,
        signer,
    }
}

#[cfg(test)]
// Test code: plain arithmetic on small constants keeps the fixtures readable.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use av_core::{Direction, Policy, Verdict, decide};
    use av_testkit::authenticode::{self as testpe, Bits, SignerSpec};

    use super::*;
    use crate::pure::SignerMeta;
    use crate::{SIG_HASH_MISMATCH, SIG_VALID, SIG_VALID_MICROSOFT, inspect_embedded};

    const A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";
    const C: &str = "cc00000000000000000000000000000000000000000000000000000000000003";

    fn entry(id: &str, category: &str, sha256: &str, extra: &str) -> String {
        format!(
            "[[signer]]\nid = \"{id}\"\ncategory = \"{category}\"\nsha256 = \"{sha256}\"\n\
             reason = \"test entry\"\n{extra}\n"
        )
    }

    fn list(entries: &[String]) -> SignerList {
        SignerList::parse(&format!("schema = 1\n{}", entries.concat())).unwrap()
    }

    fn one(category: &str, sha256: &str) -> SignerList {
        list(&[entry("SL-T1", category, sha256, "")])
    }

    fn signed_os(thumbprint: Option<&str>, timestamp: Option<i64>) -> OsTrust {
        OsTrust::Signed {
            signer: Some("Test".into()),
            catalog: false,
            microsoft_root: false,
            thumbprint_sha256: thumbprint.map(str::to_owned),
            timestamp_unix: timestamp,
        }
    }

    fn pure_info(signers: &[(&str, Option<bool>)]) -> SigInfo {
        SigInfo {
            present: true,
            digest_alg: Some("sha256".into()),
            // As `inspect_embedded` combines them: any mismatch wins, then any match.
            digest_match: if signers.iter().any(|(_, m)| *m == Some(false)) {
                Some(false)
            } else if signers.iter().any(|(_, m)| *m == Some(true)) {
                Some(true)
            } else {
                None
            },
            signers: signers
                .iter()
                .map(|(t, m)| SignerMeta {
                    subject: "CN=x".into(),
                    issuer: "CN=y".into(),
                    serial_hex: "01".into(),
                    cert_sha256: Some((*t).to_owned()),
                    ambiguous_cert_sha256: Vec::new(),
                    digest_match: *m,
                })
                .collect(),
            parse_error: None,
            incomplete: None,
        }
    }

    fn ids(signals: &[Signal]) -> Vec<&str> {
        signals.iter().map(|s| s.id.as_str()).collect()
    }

    #[test]
    fn bundled_list_parses_and_ships_no_block_or_pua_entries() {
        let bundled = SignerList::bundled().unwrap();
        // D-64 / §6.5: Phase 1.5 ships empty `pua` / `revoked-malicious` lists and no
        // `trusted` entries yet.
        assert_eq!(bundled.count(SignerCategory::Pua), 0);
        assert_eq!(bundled.count(SignerCategory::RevokedMalicious), 0);
        assert_eq!(bundled.count(SignerCategory::Trusted), 0);
    }

    #[test]
    fn parse_accepts_the_documented_schema() {
        let l = list(&[
            entry(
                "SL-0001",
                "trusted",
                A,
                "sha1 = \"00112233445566778899AABBCCDDEEFF00112233\"\nsubject = \"CN=Example\"\n\
                 issuer = \"CN=Example CA\"\nserial = \"0A1B\"\n\
                 reference = \"https://example.invalid/1\"\nadded = \"2026-11-29\"",
            ),
            entry("SL-0002", "pua", B, "not_before = \"2024-02-29\""),
            entry("SL-0003", "revoked-malicious", &C.to_uppercase(), ""),
        ]);
        assert_eq!(l.len(), 3);
        let e = l.lookup_hex(A).unwrap();
        assert_eq!(e.id, "SL-0001");
        assert_eq!(e.category, SignerCategory::Trusted);
        assert_eq!(
            e.sha1.as_deref(),
            Some("00112233445566778899aabbccddeeff00112233")
        );
        assert_eq!(e.serial.as_deref(), Some("0a1b"));
        assert_eq!(
            e.added.map(|d| d.to_string()).as_deref(),
            Some("2026-11-29")
        );
        assert_eq!(
            l.lookup_hex(B).unwrap().not_before,
            Date::parse("2024-02-29")
        );
        assert_eq!(
            l.lookup_hex(C).unwrap().id,
            "SL-0003",
            "case-insensitive hex"
        );
        assert!(l.lookup_hex(&"dd".repeat(32)).is_none());
        assert!(l.lookup_hex("zz").is_none());
        // An empty list is valid.
        assert!(SignerList::parse("schema = 1\n").unwrap().is_empty());
    }

    #[test]
    fn parse_rejections() {
        let reject = |text: &str, needle: &str| {
            let err = SignerList::parse(text).unwrap_err();
            assert!(
                err.to_string().contains(needle),
                "{text:?}: {err} does not mention {needle:?}"
            );
            assert!(!err.message.chars().any(char::is_control));
        };
        let with = |entries: &[String]| format!("schema = 1\n{}", entries.concat());
        // Duplicates (id; sha256 within and across categories, any case).
        reject(
            &with(&[entry("SL-1", "pua", A, ""), entry("SL-1", "pua", B, "")]),
            "duplicate id",
        );
        reject(
            &with(&[
                entry("SL-1", "trusted", A, ""),
                entry("SL-2", "revoked-malicious", &A.to_uppercase(), ""),
            ]),
            "duplicate sha256",
        );
        // Unknown keys (file level and entry level), unknown category, wrong schema.
        reject("schema = 1\nextra = 2\n", "unknown field");
        reject(
            &with(&[entry("SL-1", "pua", A, "colour = \"red\"")]),
            "unknown field",
        );
        reject(&with(&[entry("SL-1", "good", A, "")]), "unknown variant");
        reject("schema = 2\n", "unsupported schema");
        reject("", "missing field");
        reject("[[signer", "line 1");
        // Bad hex and bad dates.
        reject(
            &with(&[entry("SL-1", "pua", &A[..63], "")]),
            "64 hexadecimal",
        );
        reject(
            &with(&[entry("SL-1", "pua", &format!("{}g", &A[..63]), "")]),
            "64 hexadecimal",
        );
        reject(
            &with(&[entry("SL-1", "pua", A, "sha1 = \"abc\"")]),
            "40 hexadecimal",
        );
        reject(
            &with(&[entry("SL-1", "pua", A, "serial = \"xyz\"")]),
            "serial",
        );
        reject(
            &with(&[entry("SL-1", "pua", A, "added = \"2026-02-30\"")]),
            "added",
        );
        reject(
            &with(&[entry("SL-1", "pua", A, "not_before = \"26-1-1\"")]),
            "not_before",
        );
        reject(
            &with(&[entry("SL-1", "pua", A, "added = 2026-11-29")]),
            "line",
        );
        // Reason mandatory for pua / revoked-malicious; not_before not for trusted.
        reject(
            &format!(
                "schema = 1\n[[signer]]\nid = \"SL-1\"\ncategory = \"pua\"\nsha256 = \"{A}\"\n"
            ),
            "reason is mandatory",
        );
        reject(
            &format!(
                "schema = 1\n[[signer]]\nid = \"SL-1\"\ncategory = \"revoked-malicious\"\n\
                 sha256 = \"{A}\"\nreason = \"   \"\n"
            ),
            "reason is mandatory",
        );
        reject(
            &with(&[entry("SL-1", "trusted", A, "not_before = \"2026-01-01\"")]),
            "not_before applies only",
        );
        // Bad ids, long and hostile strings.
        reject(&with(&[entry("SL 1", "pua", A, "")]), "id must be");
        reject(&with(&[entry("", "pua", A, "")]), "id must be");
        reject(
            &with(&[entry(
                "SL-1",
                "pua",
                A,
                &format!("subject = \"{}\"", "x".repeat(257)),
            )]),
            "longer than",
        );
        reject(
            &with(&[entry("SL-1", "pua", A, "subject = \"Evil\\u202eCorp\"")]),
            "control or bidirectional",
        );
        reject(
            &with(&[entry("SL-1", "pua", A, "subject = \"a\\nb\"")]),
            "control or bidirectional",
        );
        // Oversize input (checked before parsing).
        reject(&" ".repeat(MAX_SIGNER_LIST_BYTES + 1), "larger than");
        let mut padded = String::from("schema = 1\n");
        padded.push_str(&"#".repeat(MAX_SIGNER_LIST_BYTES - padded.len()));
        assert_eq!(padded.len(), MAX_SIGNER_LIST_BYTES);
        assert!(
            SignerList::parse(&padded).unwrap().is_empty(),
            "exactly 1 MiB is accepted"
        );
    }

    fn raw_trusted(i: usize) -> RawEntry {
        RawEntry {
            id: format!("S{i}"),
            category: SignerCategory::Trusted,
            sha256: format!("{i:064x}"),
            sha1: None,
            subject: None,
            issuer: None,
            serial: None,
            reason: None,
            reference: None,
            added: None,
            not_before: None,
        }
    }

    fn compact(range: std::ops::Range<usize>) -> String {
        let mut text = String::from("schema = 1\n");
        for i in range {
            text.push_str(&format!(
                "[[signer]]\nid=\"S{i}\"\ncategory=\"trusted\"\nsha256=\"{i:064x}\"\n"
            ));
        }
        text
    }

    /// The entry cap: a single file of minimal entries reaches the byte cap first (~105 bytes
    /// per entry), so the cap is checked on the deserialized list and again when lists merge.
    #[test]
    fn entry_cap_is_enforced() {
        let at_cap = RawList {
            schema: 1,
            signer: (0..MAX_SIGNER_ENTRIES).map(raw_trusted).collect(),
        };
        let l = SignerList::from_raw(at_cap).unwrap();
        assert_eq!(l.len(), MAX_SIGNER_ENTRIES);
        for i in [0usize, 1, 4999, MAX_SIGNER_ENTRIES - 1] {
            assert_eq!(
                l.lookup_hex(&format!("{i:064x}")).unwrap().id,
                format!("S{i}")
            );
        }
        let over = RawList {
            schema: 1,
            signer: (0..=MAX_SIGNER_ENTRIES).map(raw_trusted).collect(),
        };
        let err = SignerList::from_raw(over).unwrap_err();
        assert!(err.message.contains("more than"), "{err}");
        // Two files of 5,000 and 5,001 entries: each parses, together they exceed the cap.
        let half = MAX_SIGNER_ENTRIES / 2;
        let first = compact(0..half);
        let second = compact(half..MAX_SIGNER_ENTRIES + 1);
        assert!(first.len() <= MAX_SIGNER_LIST_BYTES && second.len() <= MAX_SIGNER_LIST_BYTES);
        let mut merged = SignerList::parse(&first).unwrap();
        let err = merged
            .merge(SignerList::parse(&second).unwrap())
            .unwrap_err();
        assert!(err.message.contains("more than"), "{err}");
        assert_eq!(merged.len(), half, "a failed merge changes nothing");
        merged
            .merge(SignerList::parse(&compact(half..MAX_SIGNER_ENTRIES)).unwrap())
            .unwrap();
        assert_eq!(merged.len(), MAX_SIGNER_ENTRIES);
    }

    #[test]
    fn merge_keeps_ids_and_thumbprints_unique() {
        let mut base = one("trusted", A);
        let before = base.clone();
        assert!(base.merge(list(&[entry("SL-T1", "pua", B, "")])).is_err());
        assert!(base.merge(list(&[entry("SL-X", "pua", A, "")])).is_err());
        assert_eq!(base, before, "a failed merge changes nothing");
        base.merge(list(&[entry("SL-X", "pua", B, "")])).unwrap();
        assert_eq!(base.len(), 2);
        assert_eq!(base.lookup_hex(B).unwrap().id, "SL-X");
    }

    #[test]
    fn dates() {
        assert_eq!(Date::parse("1970-01-01").unwrap().unix_start(), 0);
        assert_eq!(Date::parse("2000-03-01").unwrap().unix_start(), 951_868_800);
        assert_eq!(
            Date::parse("2026-11-29").unwrap().unix_start(),
            1_795_910_400
        );
        assert!(Date::parse("2023-02-29").is_none());
        assert!(Date::parse("2024-02-29").is_some());
        assert!(Date::parse("1900-02-29").is_none());
        assert!(Date::parse("1969-12-31").is_none());
        assert!(Date::parse("2026-13-01").is_none());
        assert!(Date::parse("2026-00-10").is_none());
        assert!(Date::parse("2026-1-010").is_none());
        assert!(Date::parse("+026-01-01").is_none());
        assert!(Date::parse("２０２６-01-01").is_none());
    }

    #[test]
    fn empty_list_changes_nothing() {
        let info = pure_info(&[(A, Some(true))]);
        let os = signed_os(Some(A), None);
        assert_eq!(
            signer_signals(&info, Some(&os), &SignerList::new()),
            SignerOutcome::default()
        );
        let out = signature_signals(&info, Some(&os), &SignerList::new());
        assert_eq!(out.signals, crate::to_signals(&info, Some(&os)));
        assert_eq!(out.reputation_basis, Some(ReputationBasis::OsSignature));
    }

    #[test]
    fn pure_block_list_hit_needs_a_matching_digest() {
        let l = one("revoked-malicious", A);
        let p = Policy::default();
        // Bound: digest of that signature matches → decisive.
        let out = signature_signals(&pure_info(&[(A, Some(true))]), None, &l);
        let block = out
            .signals
            .iter()
            .find(|s| s.id == SIG_SIGNER_BLOCKLIST)
            .unwrap();
        assert_eq!(block.source, SignalSource::SignerList);
        assert_eq!((block.direction, block.score), (Direction::Malicious, 100));
        assert_eq!(block.attack, ["T1553.002"]);
        let d = decide(&out.signals, &p);
        assert_eq!(d.verdict, Verdict::Malicious);
        assert_eq!(d.reasons, [SIG_SIGNER_BLOCKLIST]);
        assert_eq!(out.reputation_basis, None);
        // Mismatch → claimed + mismatch, capped → Suspicious, never Malicious.
        let out = signature_signals(&pure_info(&[(A, Some(false))]), None, &l);
        assert_eq!(
            ids(&out.signals),
            [SIG_HASH_MISMATCH, SIG_SIGNER_BLOCKLIST_CLAIMED]
        );
        let d = decide(&out.signals, &p);
        assert_eq!((d.verdict, d.score), (Verdict::Suspicious, 60));
        // Not checked (unsupported algorithm) → claimed only.
        let out = signature_signals(&pure_info(&[(A, None)]), None, &l);
        assert!(ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST_CLAIMED));
        assert_eq!(decide(&out.signals, &p).verdict, Verdict::Suspicious);
        // A copied block-listed signature next to the file's own valid one does not bind.
        let out = signature_signals(&pure_info(&[(B, Some(true)), (A, Some(false))]), None, &l);
        assert!(!ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST));
        assert!(ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST_CLAIMED));
    }

    #[test]
    fn os_results_bind_and_suppress_valid() {
        let l = list(&[
            entry("SL-B", "revoked-malicious", A, ""),
            entry("SL-P", "pua", B, ""),
        ]);
        let p = Policy::default();
        // OS-verified block-listed signer (e.g. a catalog signer, no pure signature at all).
        let unsigned_pure = SigInfo::default();
        let out = signature_signals(&unsigned_pure, Some(&signed_os(Some(A), None)), &l);
        assert_eq!(
            ids(&out.signals),
            [SIG_SIGNER_BLOCKLIST],
            "no SIG-VALID (K-2)"
        );
        assert_eq!(decide(&out.signals, &p).verdict, Verdict::Malicious);
        assert_eq!(out.reputation_basis, None);
        // Revoked / expired certificate: still binds.
        for hresult in [0x800B_010C_u32, 0x800B_0101, 0x800B_0111] {
            let os = OsTrust::Invalid {
                hresult: hresult.cast_signed(),
                thumbprint_sha256: Some(A.into()),
                timestamp_unix: None,
            };
            let out = signature_signals(&unsigned_pure, Some(&os), &l);
            assert!(
                ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST),
                "{hresult:x}"
            );
        }
        // Bad digest or a generic failure: does not bind.
        for hresult in [TRUST_E_BAD_DIGEST.cast_unsigned(), 0x800B_010B, 0x800B_0100] {
            let os = OsTrust::Invalid {
                hresult: hresult.cast_signed(),
                thumbprint_sha256: Some(A.into()),
                timestamp_unix: None,
            };
            let out = signature_signals(&unsigned_pure, Some(&os), &l);
            assert!(
                !ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST),
                "{hresult:x}"
            );
            assert!(
                ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST_CLAIMED),
                "{hresult:x}"
            );
            assert_ne!(decide(&out.signals, &p).verdict, Verdict::Malicious);
        }
        // PUA + valid OS signature → Suspicious, no SIG-VALID.
        for microsoft_root in [false, true] {
            let os = OsTrust::Signed {
                signer: None,
                catalog: false,
                microsoft_root,
                thumbprint_sha256: Some(B.into()),
                timestamp_unix: None,
            };
            let out = signature_signals(&pure_info(&[(B, Some(true))]), Some(&os), &l);
            assert_eq!(ids(&out.signals), [SIG_SIGNER_PUA]);
            assert!(
                !ids(&out.signals)
                    .iter()
                    .any(|i| *i == SIG_VALID || *i == SIG_VALID_MICROSOFT)
            );
            let d = decide(&out.signals, &p);
            assert_eq!((d.verdict, d.score), (Verdict::Suspicious, 40));
            assert_eq!(out.reputation_basis, None);
            assert!(out.signer.flagged);
        }
        // An unbound PUA claim emits nothing itself but still suppresses the benign signal.
        let out = signature_signals(
            &pure_info(&[(B, Some(false))]),
            Some(&signed_os(Some(C), None)),
            &l,
        );
        assert!(out.signals.iter().all(|s| s.direction != Direction::Benign));
        assert!(!ids(&out.signals).contains(&SIG_SIGNER_PUA));
    }

    #[test]
    fn trusted_needs_the_os() {
        let l = one("trusted", A);
        // Pure only: never trusted, never a reputation.
        let out = signature_signals(&pure_info(&[(A, Some(true))]), None, &l);
        assert!(!ids(&out.signals).contains(&SIG_SIGNER_TRUSTED));
        assert_eq!(out.signer.trusted, None);
        assert_eq!(out.reputation_basis, None);
        // OS rejected the signature: not trusted.
        let os = OsTrust::Invalid {
            hresult: 0x800B_0101_u32.cast_signed(),
            thumbprint_sha256: Some(A.into()),
            timestamp_unix: None,
        };
        let out = signature_signals(&pure_info(&[(A, Some(true))]), Some(&os), &l);
        assert!(!ids(&out.signals).contains(&SIG_SIGNER_TRUSTED));
        // OS-verified and listed: Info signal, no score change, trusted basis.
        let os = signed_os(Some(A), None);
        let out = signature_signals(&SigInfo::default(), Some(&os), &l);
        assert_eq!(ids(&out.signals), [SIG_VALID, SIG_SIGNER_TRUSTED]);
        let trusted = out
            .signals
            .iter()
            .find(|s| s.id == SIG_SIGNER_TRUSTED)
            .unwrap();
        assert_eq!((trusted.direction, trusted.score), (Direction::Info, 0));
        assert_eq!(out.signer.trusted.as_deref(), Some("SL-T1"));
        assert_eq!(out.reputation_basis, Some(ReputationBasis::TrustedSigner));
        let plain = decide(
            &crate::to_signals(&SigInfo::default(), Some(&os)),
            &Policy::default(),
        );
        assert_eq!(
            decide(&out.signals, &Policy::default()),
            plain,
            "no score effect"
        );
        // OS-verified, but the trusted certificate only appears in the pure data.
        let out = signature_signals(
            &pure_info(&[(A, Some(true))]),
            Some(&signed_os(Some(B), None)),
            &l,
        );
        assert!(!ids(&out.signals).contains(&SIG_SIGNER_TRUSTED));
        assert_eq!(out.reputation_basis, Some(ReputationBasis::OsSignature));
        // A flagged secondary signer cancels trust.
        let both = list(&[entry("SL-T", "trusted", A, ""), entry("SL-P", "pua", B, "")]);
        let out = signature_signals(&pure_info(&[(B, Some(true))]), Some(&os), &both);
        assert!(!ids(&out.signals).contains(&SIG_SIGNER_TRUSTED));
        assert!(out.signals.iter().all(|s| s.direction != Direction::Benign));
        assert_eq!(out.reputation_basis, None);
        // D-66 (c): so does a block-listed secondary signer whose signature does not bind the
        // file (claimed only), whatever its digest state.
        let claimed = list(&[
            entry("SL-T", "trusted", A, ""),
            entry("SL-B", "revoked-malicious", B, ""),
        ]);
        for digest in [Some(false), None] {
            let out = signature_signals(
                &pure_info(&[(A, Some(true)), (B, digest)]),
                Some(&os),
                &claimed,
            );
            assert!(ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST_CLAIMED));
            assert!(!ids(&out.signals).contains(&SIG_SIGNER_TRUSTED));
            assert!(out.signals.iter().all(|s| s.direction != Direction::Benign));
            assert!(out.signer.flagged && out.signer.trusted.is_none());
            assert_eq!(out.reputation_basis, None);
        }
    }

    /// §6.6: `not_before` spares a signature with an OS-verified signing time before it; a
    /// later time, or no trustworthy time (pure path, no timestamp), keeps the entry active.
    #[test]
    fn not_before_needs_a_trustworthy_earlier_time() {
        let l = list(&[entry(
            "SL-B",
            "revoked-malicious",
            A,
            "not_before = \"2025-01-01\"",
        )]);
        let day = Date::parse("2025-01-01").unwrap().unix_start();
        let blocked = |info: &SigInfo, os: Option<&OsTrust>| {
            ids(&signer_signals(info, os, &l).signals).contains(&SIG_SIGNER_BLOCKLIST)
        };
        let none = SigInfo::default();
        assert!(!blocked(&none, Some(&signed_os(Some(A), Some(day - 1)))));
        let exempt = signer_signals(&none, Some(&signed_os(Some(A), Some(day - 1))), &l);
        assert!(exempt.hits[0].exempt && !exempt.flagged && exempt.signals.is_empty());
        assert!(blocked(&none, Some(&signed_os(Some(A), Some(day)))));
        assert!(blocked(&none, Some(&signed_os(Some(A), None))));
        // Pure path: no trustworthy time, the entry applies.
        assert!(blocked(&pure_info(&[(A, Some(true))]), None));
        // A timestamp about another certificate does not exempt this one.
        assert!(blocked(
            &pure_info(&[(A, Some(true))]),
            Some(&signed_os(Some(B), Some(0)))
        ));
        // An exempted entry leaves the OS signature benign and the file Known.
        let out = signature_signals(&none, Some(&signed_os(Some(A), Some(day - 1))), &l);
        assert_eq!(ids(&out.signals), [SIG_VALID]);
        assert_eq!(out.reputation_basis, Some(ReputationBasis::OsSignature));
    }

    /// Same subject, issuer and serial with a different key: different thumbprint, no hit.
    #[test]
    fn identity_is_the_thumbprint_not_the_names() {
        let listed = SignerSpec::default();
        let lookalike = SignerSpec {
            public_key: vec![0x99; 16],
            ..SignerSpec::default()
        };
        let l = list(&[entry(
            "SL-B",
            "revoked-malicious",
            &listed.thumbprint_hex(),
            "",
        )]);
        let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &lookalike);
        let info = inspect_embedded(&pe);
        assert_eq!(info.signers[0].subject, "CN=av-sig test signer");
        let out = signature_signals(&info, None, &l);
        assert!(out.signer.hits.is_empty(), "{:?}", out.signer.hits);
        assert!(
            !ids(&out.signals)
                .iter()
                .any(|i| i.starts_with("SIG-SIGNER"))
        );
        // The listed certificate itself is found through the real inspection path.
        let (pe, thumbprint) = testpe::pe_authenticode(Bits::Pe32, &listed);
        assert_eq!(hex(&thumbprint), listed.thumbprint_hex());
        let out = signature_signals(&inspect_embedded(&pe), None, &l);
        assert_eq!(ids(&out.signals), [SIG_PRESENT_ID, SIG_SIGNER_BLOCKLIST]);
    }

    const SIG_PRESENT_ID: &str = crate::SIG_PRESENT;

    /// L-2 (D-92): a decoy certificate with the block-listed signer's issuer and serial number
    /// stored first no longer hides the listed certificate. The pure path cannot tell which of
    /// the two signed, so the hit is a claim (not decisive) and trust is removed; the OS result
    /// (which names the verified signer) is decisive.
    #[test]
    fn decoy_certificate_does_not_hide_a_listed_signer() {
        let listed = SignerSpec::default();
        let decoy = SignerSpec {
            public_key: vec![0x01; 16],
            ..SignerSpec::default()
        };
        let spec = SignerSpec {
            decoys: vec![decoy.clone()],
            ..listed.clone()
        };
        let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
        let info = inspect_embedded(&pe);
        assert_eq!(info.signers[0].cert_sha256, None);
        let l = list(&[entry(
            "SL-B",
            "revoked-malicious",
            &listed.thumbprint_hex(),
            "",
        )]);
        let out = signature_signals(&info, None, &l);
        assert_eq!(
            ids(&out.signals),
            [SIG_PRESENT_ID, SIG_SIGNER_BLOCKLIST_CLAIMED]
        );
        assert!(out.signer.flagged);
        assert_eq!(out.signer.hits.len(), 1);
        assert!(!out.signer.hits[0].bound);
        // The OS verified the listed certificate: decisive.
        let os = signed_os(Some(&listed.thumbprint_hex()), None);
        let out = signature_signals(&info, Some(&os), &l);
        assert!(ids(&out.signals).contains(&SIG_SIGNER_BLOCKLIST));
        assert_eq!(out.reputation_basis, None);
        // A PUA entry on either certificate flags the object (no signal without a binding).
        let l = list(&[entry("SL-P", "pua", &decoy.thumbprint_hex(), "")]);
        let out = signature_signals(&info, None, &l);
        assert!(out.signer.flagged);
        assert!(!ids(&out.signals).contains(&SIG_SIGNER_PUA));
    }

    #[test]
    fn every_signature_is_checked_and_each_entry_reported_once() {
        let l = list(&[
            entry("SL-P", "pua", B, ""),
            entry("SL-B", "revoked-malicious", A, ""),
        ]);
        let info = pure_info(&[
            (C, Some(true)),
            (B, Some(true)),
            (A, Some(true)),
            (A, Some(true)),
        ]);
        let out = signer_signals(&info, Some(&signed_os(Some(A), None)), &l);
        assert_eq!(ids(&out.signals), [SIG_SIGNER_BLOCKLIST, SIG_SIGNER_PUA]);
        assert_eq!(out.hits.len(), 2);
        assert!(out.hits.iter().all(|h| h.bound && !h.exempt));
    }

    #[test]
    fn hostile_list_text_is_sanitized_in_reasons() {
        // Validation rejects control characters; reasons are still passed through `sanitize`.
        let l = list(&[entry(
            "SL-B",
            "revoked-malicious",
            A,
            "subject = \"Evil Corp\"",
        )]);
        let out = signer_signals(&pure_info(&[(A, Some(true))]), None, &l);
        let reason = &out.signals[0].reason;
        assert!(reason.contains("SL-B") && reason.contains("Evil Corp") && reason.contains(A));
        assert!(!reason.chars().any(char::is_control));
    }
}
