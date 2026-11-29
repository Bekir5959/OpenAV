// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzzy hashing (H-8, D-75): the TLSH digest (`tlsh2`, 128 buckets, 1-byte checksum, the
//! standard `T1` + 70 hex form) of every whole PE/MZ object of [`TLSH_MIN_SIZE`] to
//! [`TLSH_MAX_SIZE`] bytes is reported ([`crate::engine::ObjectReport::tlsh`]) and compared with
//! a family list ([`FamilyList`], TOML schema in `docs/RULES.md` §6).
//!
//! | Id | Source | Band (TLSH `diff` with length) | Direction / confidence / score |
//! |---|---|---|---|
//! | [`FUZZY_TLSH_NEAR`] | `Fuzzy` (cap 40, not decisive) | ≤ min(30, entry `max_distance`) | Suspicious / 70 / 40 |
//! | [`FUZZY_TLSH_FAR`] | `Fuzzy` | 31 … min(70, entry `max_distance`) | Suspicious / 40 / 20 |
//!
//! At most one signal per object, for the best match (smallest distance; the first entry in
//! list order on a tie); its reason names the entry, the family and the distance. A near match
//! alone is `Suspicious`, never `Malicious`; a far match only corroborates other sources.
//!
//! The bundled list `rules/fuzzy/families.toml` is compiled in ([`FamilyList::bundled`]) and
//! ships **empty** (project decision §6.5 of `docs/PHASE1_5_DESIGN_CDE.md`): no family digest
//! may be derived from samples, and none are kept in the repository. Embedders merge a list
//! file ([`FamilyList::merge`]); `av-cli` takes `--fuzzy-families FILE`.
//!
//! `tlsh2` is third-party code run on untrusted bytes: it is only fed objects of at most
//! [`TLSH_MAX_SIZE`] bytes (its bucket counters and quartile products are 32-bit; this bound
//! keeps every product far below `u32::MAX`), and the call is wrapped in `catch_unwind` as
//! defence in depth (fuzz target `tlsh_digest`).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::str::FromStr;

use av_core::{Signal, SignalSource};
use serde::Deserialize;
use tlsh2::{TlshDefault, TlshDefaultBuilder};

use crate::lists::{self, ListError};

/// A TLSH digest within `min(30, max_distance)` of a family list entry.
pub const FUZZY_TLSH_NEAR: &str = "FUZZY-TLSH-NEAR";
/// A TLSH digest at 31 … `min(70, max_distance)` from a family list entry.
pub const FUZZY_TLSH_FAR: &str = "FUZZY-TLSH-FAR";

/// Smallest object that gets a TLSH digest, in bytes (upstream's conservative minimum).
pub const TLSH_MIN_SIZE: usize = 256;
/// Largest object that gets a TLSH digest, in bytes (the digest is O(n)).
pub const TLSH_MAX_SIZE: usize = 32 * 1024 * 1024;
/// Upper end of the near band.
pub const NEAR_MAX_DISTANCE: u32 = 30;
/// Upper end of the far band and the largest `max_distance` an entry may set.
pub const FAR_MAX_DISTANCE: u32 = 70;
/// `max_distance` of an entry that does not set one.
pub const DEFAULT_MAX_DISTANCE: u32 = 30;

/// The only family list schema version understood.
pub const FAMILY_LIST_SCHEMA: u32 = 1;
/// Largest family list accepted, in bytes.
pub const MAX_FAMILY_LIST_BYTES: usize = 1024 * 1024;
/// Most entries one list (or all merged lists together) may hold.
pub const MAX_FAMILY_ENTRIES: usize = 10_000;

/// Length of a TLSH digest in its text form (`T1` + 70 hex digits).
pub const TLSH_TEXT_LEN: usize = 72;

/// The bundled list (compiled in, design K-8; signed updates arrive in Phase 9).
const BUNDLED: &str = include_str!("../../../rules/fuzzy/families.toml");

/// A TLSH digest: its canonical text (upper-case hex) and the parsed form used for distances.
#[derive(Clone)]
pub struct TlshDigest {
    text: String,
    parsed: TlshDefault,
}

impl std::fmt::Debug for TlshDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TlshDigest").field(&self.text).finish()
    }
}

impl PartialEq for TlshDigest {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for TlshDigest {}

/// Result of [`TlshDigest::compute_checked`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlshOutcome {
    /// The digest.
    Digest(TlshDigest),
    /// No digest by TLSH's documented bounds: outside [`TLSH_MIN_SIZE`] … [`TLSH_MAX_SIZE`] or
    /// too little variation (not a failed scan).
    NoDigest,
    /// The TLSH library failed (a caught panic, or output that is not text): the object was
    /// not compared with the family list, which the caller must report (audit finding L-5,
    /// D-93).
    Failed,
}

#[cfg(test)]
thread_local! {
    /// Test hook: the next [`TlshDigest::compute_checked`] on this thread panics inside the
    /// library call, as a defect of the third-party code would.
    static PANIC_NEXT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test hook: makes the next TLSH computation on this thread panic (see [`TlshOutcome::Failed`]).
#[cfg(test)]
pub(crate) fn panic_next_computation() {
    PANIC_NEXT.set(true);
}

impl TlshDigest {
    /// The digest of `data`, or `None` when `data` is outside [`TLSH_MIN_SIZE`] …
    /// [`TLSH_MAX_SIZE`] or has too little variation for TLSH (e.g. one repeated byte) — or
    /// when the library failed; [`TlshDigest::compute_checked`] tells these apart.
    #[must_use]
    pub fn compute(data: &[u8]) -> Option<Self> {
        match Self::compute_checked(data) {
            TlshOutcome::Digest(digest) => Some(digest),
            TlshOutcome::NoDigest | TlshOutcome::Failed => None,
        }
    }

    /// The digest of `data`, telling "no digest by TLSH's bounds" apart from a failure of the
    /// library (a caught panic).
    #[must_use]
    pub fn compute_checked(data: &[u8]) -> TlshOutcome {
        if !(TLSH_MIN_SIZE..=TLSH_MAX_SIZE).contains(&data.len()) {
            return TlshOutcome::NoDigest;
        }
        // Defence in depth: third-party code on untrusted bytes. `&[u8]` is unwind-safe.
        let built = catch_unwind(AssertUnwindSafe(|| {
            #[cfg(test)]
            #[allow(clippy::panic)]
            if PANIC_NEXT.take() {
                panic!("injected TLSH failure");
            }
            TlshDefaultBuilder::build_from(data)
        }));
        let parsed = match built {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return TlshOutcome::NoDigest,
            Err(_) => return TlshOutcome::Failed,
        };
        match String::from_utf8(parsed.hash().to_vec()) {
            Ok(text) => TlshOutcome::Digest(Self { text, parsed }),
            Err(_) => TlshOutcome::Failed,
        }
    }

    /// Parses `T1` + 70 hex digits (any case). Anything else, including surrounding
    /// whitespace, is rejected.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != TLSH_TEXT_LEN || !text.is_ascii() {
            return None;
        }
        let parsed = TlshDefault::from_str(text).ok()?;
        // Canonical form: what `tlsh2` prints for the parsed digest.
        let text = String::from_utf8(parsed.hash().to_vec()).ok()?;
        Some(Self { text, parsed })
    }

    /// The canonical text form (`T1` + 70 upper-case hex digits).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// TLSH distance to `other`, including the length component (0 = identical digests).
    #[must_use]
    pub fn distance(&self, other: &Self) -> u32 {
        u32::try_from(self.parsed.diff(&other.parsed, true)).unwrap_or(u32::MAX)
    }
}

/// One validated family list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyEntry {
    /// Unique id (e.g. `F-0001`).
    pub id: String,
    /// Family name shown in the signal reason.
    pub family: String,
    /// The reference digest.
    pub digest: TlshDigest,
    /// Largest distance that still matches this entry (≤ [`FAR_MAX_DISTANCE`]).
    pub max_distance: u32,
    /// Where the digest comes from (documentation).
    pub reference: Option<String>,
    /// Known false positives (documentation).
    pub false_positives: Option<String>,
    /// When the entry was added (`YYYY-MM-DD`, documentation).
    pub added: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    schema: u32,
    #[serde(default)]
    family: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    id: String,
    family: String,
    tlsh: String,
    max_distance: Option<u32>,
    reference: Option<String>,
    false_positives: Option<String>,
    added: Option<String>,
}

fn validate(raw: RawEntry) -> Result<FamilyEntry, String> {
    let id = lists::id(raw.id)?;
    let family = lists::text("family", raw.family).map_err(|e| format!("{id}: {e}"))?;
    let digest = TlshDigest::parse(&raw.tlsh)
        .ok_or_else(|| format!("{id}: tlsh must be T1 followed by 70 hexadecimal characters"))?;
    let max_distance = raw.max_distance.unwrap_or(DEFAULT_MAX_DISTANCE);
    if max_distance > FAR_MAX_DISTANCE {
        return Err(format!(
            "{id}: max_distance must be at most {FAR_MAX_DISTANCE}"
        ));
    }
    let field = |name: &str, v| lists::optional_text(name, v).map_err(|e| format!("{id}: {e}"));
    let reference = field("reference", raw.reference)?;
    let false_positives = field("false_positives", raw.false_positives)?;
    let added = lists::optional_date("added", raw.added).map_err(|e| format!("{id}: {e}"))?;
    Ok(FamilyEntry {
        id,
        family,
        digest,
        max_distance,
        reference,
        false_positives,
        added,
    })
}

/// Which band a match falls into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    /// ≤ min(30, `max_distance`): [`FUZZY_TLSH_NEAR`].
    Near,
    /// 31 … min(70, `max_distance`): [`FUZZY_TLSH_FAR`].
    Far,
}

/// The best family match of a digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FamilyMatch<'a> {
    /// The matched entry.
    pub entry: &'a FamilyEntry,
    /// TLSH distance (with length).
    pub distance: u32,
    /// Band of the distance for this entry.
    pub band: Band,
}

impl FamilyMatch<'_> {
    /// The signal for this match (see the module table).
    #[must_use]
    pub fn signal(&self) -> Signal {
        let (id, confidence, score, kind) = match self.band {
            Band::Near => (FUZZY_TLSH_NEAR, 70, 40, "near"),
            Band::Far => (FUZZY_TLSH_FAR, 40, 20, "far"),
        };
        Signal::suspicious(
            SignalSource::Fuzzy,
            confidence,
            score,
            id,
            format!(
                "TLSH digest is {kind} family list entry {} ({}): distance {}",
                self.entry.id, self.entry.family, self.distance
            ),
        )
    }
}

/// A validated family list (linear scan; an index is out of scope at ≤ 10,000 entries).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FamilyList {
    entries: Vec<FamilyEntry>,
}

impl FamilyList {
    /// An empty list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The bundled list `rules/fuzzy/families.toml` (compiled in; ships empty).
    ///
    /// # Errors
    /// If the bundled file is invalid (a unit test guarantees it is not).
    pub fn bundled() -> Result<Self, ListError> {
        Self::parse(BUNDLED)
    }

    /// Parses and validates a family list (`docs/RULES.md` §6). The input is hostile: at most
    /// [`MAX_FAMILY_LIST_BYTES`] bytes and [`MAX_FAMILY_ENTRIES`] entries, unknown keys
    /// rejected, digests parsed with `tlsh2`, `max_distance` ≤ [`FAR_MAX_DISTANCE`], unique ids
    /// and digests, bounded text fields without control or bidi characters. The whole list is
    /// rejected on the first problem.
    ///
    /// # Errors
    /// The first problem found.
    pub fn parse(text: &str) -> Result<Self, ListError> {
        let raw: RawList = lists::parse_toml(text, MAX_FAMILY_LIST_BYTES)?;
        if raw.schema != FAMILY_LIST_SCHEMA {
            return Err(ListError::file(format!(
                "unsupported schema {} (expected {FAMILY_LIST_SCHEMA})",
                raw.schema
            )));
        }
        if raw.family.len() > MAX_FAMILY_ENTRIES {
            return Err(ListError::file(format!(
                "more than {MAX_FAMILY_ENTRIES} entries"
            )));
        }
        let entries = raw
            .family
            .into_iter()
            .enumerate()
            .map(|(i, e)| validate(e).map_err(|m| ListError::entry(i, m)))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_entries(entries)
    }

    fn from_entries(entries: Vec<FamilyEntry>) -> Result<Self, ListError> {
        if let Some((i, id)) = lists::first_duplicate(entries.iter().map(|e| e.id.as_str())) {
            return Err(ListError::entry(i, format!("duplicate id {id}")));
        }
        if let Some((i, digest)) = lists::first_duplicate(entries.iter().map(|e| e.digest.as_str()))
        {
            return Err(ListError::entry(i, format!("duplicate tlsh {digest}")));
        }
        Ok(Self { entries })
    }

    /// Adds every entry of `other` (a list file). Ids and digests stay unique across both
    /// lists and the total stays within [`MAX_FAMILY_ENTRIES`].
    ///
    /// # Errors
    /// The first conflict (entry numbers count from the start of `other`); `self` is then
    /// unchanged.
    pub fn merge(&mut self, other: Self) -> Result<(), ListError> {
        if self.entries.len().saturating_add(other.entries.len()) > MAX_FAMILY_ENTRIES {
            return Err(ListError::file(format!(
                "more than {MAX_FAMILY_ENTRIES} entries in all lists together"
            )));
        }
        let offset = self.entries.len();
        let mut entries = self.entries.clone();
        entries.extend(other.entries);
        let merged = Self::from_entries(entries).map_err(|mut e| {
            e.entry = e.entry.map(|i| i.saturating_sub(offset));
            e
        })?;
        *self = merged;
        Ok(())
    }

    /// In-process identity of the list (D-86): equal for lists with the same entries in the
    /// same order. Part of [`crate::engine::Engine::definitions_fingerprint`].
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        lists::fingerprint("av-scan fuzzy families v1", &self.entries)
    }

    /// All entries in list order.
    #[must_use]
    pub fn entries(&self) -> &[FamilyEntry] {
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

    /// The best match of `digest`: among the entries within their own `min(70, max_distance)`,
    /// the one with the smallest distance (the first in list order on a tie).
    #[must_use]
    pub fn best_match(&self, digest: &TlshDigest) -> Option<FamilyMatch<'_>> {
        let mut best: Option<FamilyMatch<'_>> = None;
        for entry in &self.entries {
            let distance = digest.distance(&entry.digest);
            if distance > entry.max_distance.min(FAR_MAX_DISTANCE) {
                continue;
            }
            if best.is_some_and(|b| b.distance <= distance) {
                continue;
            }
            let band = if distance <= entry.max_distance.min(NEAR_MAX_DISTANCE) {
                Band::Near
            } else {
                Band::Far
            };
            best = Some(FamilyMatch {
                entry,
                distance,
                band,
            });
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic pseudo-random bytes (xorshift64*).
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut s = seed.max(1);
        (0..len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
            })
            .collect()
    }

    fn entry(id: &str, tlsh: &str, extra: &str) -> String {
        format!("[[family]]\nid = \"{id}\"\nfamily = \"Test.Family\"\ntlsh = \"{tlsh}\"\n{extra}\n")
    }

    #[test]
    fn bundled_list_is_valid_and_empty() {
        assert!(FamilyList::bundled().unwrap().is_empty());
    }

    #[test]
    fn digests_need_size_and_variation() {
        assert!(TlshDigest::compute(&noise(1, TLSH_MIN_SIZE - 1)).is_none());
        assert!(TlshDigest::compute(&[0x41; 4096]).is_none());
        assert!(TlshDigest::compute(&[]).is_none());
        let d = TlshDigest::compute(&noise(1, 4096)).unwrap();
        assert_eq!(d.as_str().len(), TLSH_TEXT_LEN);
        assert!(d.as_str().starts_with("T1"));
        assert_eq!(TlshDigest::parse(d.as_str()), Some(d.clone()));
        assert_eq!(
            TlshDigest::parse(&d.as_str().to_lowercase().replacen('t', "T", 1)),
            Some(d.clone())
        );
        assert_eq!(d.distance(&d), 0);
        for bad in [
            "",
            "T1",
            "X1",
            &format!(" {}", d.as_str()),
            &"T1é".repeat(24),
        ] {
            assert!(TlshDigest::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn bands_and_best_match() {
        let base = noise(7, 64 * 1024);
        let mut variant = base.clone();
        variant[1000] ^= 0xFF;
        let d_base = TlshDigest::compute(&base).unwrap();
        let d_var = TlshDigest::compute(&variant).unwrap();
        let unrelated = TlshDigest::compute(&noise(99, 64 * 1024)).unwrap();
        assert!(d_base.distance(&d_var) <= NEAR_MAX_DISTANCE);
        assert!(d_base.distance(&unrelated) > FAR_MAX_DISTANCE);
        let list = FamilyList::parse(&format!(
            "schema = 1\n{}",
            entry("F-0001", d_base.as_str(), "")
        ))
        .unwrap();
        let m = list.best_match(&d_var).unwrap();
        assert_eq!((m.entry.id.as_str(), m.band), ("F-0001", Band::Near));
        let s = m.signal();
        assert_eq!(
            (s.id.as_str(), s.score, s.source),
            (FUZZY_TLSH_NEAR, 40, SignalSource::Fuzzy)
        );
        assert!(s.reason.contains("Test.Family") && s.reason.contains("F-0001"));
        assert!(list.best_match(&unrelated).is_none());

        // max_distance 0 only matches identical digests.
        let strict = FamilyList::parse(&format!(
            "schema = 1\n{}",
            entry("F-0001", d_base.as_str(), "max_distance = 0")
        ))
        .unwrap();
        assert!(strict.best_match(&d_var).is_none() || d_base.distance(&d_var) == 0);
        assert!(strict.best_match(&d_base).is_some());
    }

    #[test]
    fn far_band_and_tie_breaking() {
        // Find a variant in the far band by flipping more and more bytes.
        let base = noise(3, 64 * 1024);
        let d_base = TlshDigest::compute(&base).unwrap();
        let mut far = None;
        let mut v = base.clone();
        for i in 0..4000 {
            let at = (i * 9973) % v.len();
            v[at] = v[at].wrapping_add(0x55);
            let d = TlshDigest::compute(&v).unwrap();
            let dist = d_base.distance(&d);
            if (NEAR_MAX_DISTANCE + 1..=FAR_MAX_DISTANCE).contains(&dist) {
                far = Some((d, dist));
                break;
            }
        }
        let (d_far, dist) = far.expect("a variant in the far band");
        let wide = entry("F-0002", d_base.as_str(), "max_distance = 70");
        let list = FamilyList::parse(&format!("schema = 1\n{wide}")).unwrap();
        let m = list.best_match(&d_far).unwrap();
        assert_eq!((m.band, m.distance), (Band::Far, dist));
        assert_eq!(m.signal().id, FUZZY_TLSH_FAR);
        assert_eq!(m.signal().score, 20);
        // The default max_distance (30) does not reach the far band.
        let narrow = FamilyList::parse(&format!(
            "schema = 1\n{}",
            entry("F-0003", d_base.as_str(), "")
        ))
        .unwrap();
        assert!(narrow.best_match(&d_far).is_none());
        // The closer of two matching entries wins.
        let both = FamilyList::parse(&format!(
            "schema = 1\n{wide}{}",
            entry("F-0004", d_far.as_str(), "")
        ))
        .unwrap();
        let m = both.best_match(&d_far).unwrap();
        assert_eq!(
            (m.entry.id.as_str(), m.distance, m.band),
            ("F-0004", 0, Band::Near)
        );
    }

    #[test]
    fn parse_rejections() {
        let d = TlshDigest::compute(&noise(5, 4096)).unwrap();
        let ok = entry("F-0001", d.as_str(), "");
        let cases = [
            ("schema = 2\n".to_owned(), "unsupported schema"),
            ("schema = 1\nsurprise = 1\n".to_owned(), "unknown field"),
            (
                format!("schema = 1\n{}", entry("F-0001", d.as_str(), "colour = 1")),
                "unknown field",
            ),
            (
                format!("schema = 1\n{}", entry("F-0001", "T1XYZ", "")),
                "tlsh must be",
            ),
            (
                format!("schema = 1\n{}", entry("F 1", d.as_str(), "")),
                "id must be",
            ),
            (
                format!(
                    "schema = 1\n{}",
                    entry("F-0001", d.as_str(), "max_distance = 71")
                ),
                "max_distance",
            ),
            (
                format!(
                    "schema = 1\n{}",
                    entry("F-0001", d.as_str(), "added = \"yesterday\"")
                ),
                "added",
            ),
            (
                format!(
                    "schema = 1\n{}",
                    entry("F-0001", d.as_str(), "reference = \"a\\u202eb\"")
                ),
                "control or bidirectional",
            ),
            (format!("schema = 1\n{ok}{ok}"), "duplicate id"),
            (
                format!(
                    "schema = 1\n{ok}{}",
                    entry(
                        "F-0002",
                        &d.as_str().to_lowercase().replacen('t', "T", 1),
                        ""
                    )
                ),
                "duplicate tlsh",
            ),
            (" ".repeat(MAX_FAMILY_LIST_BYTES + 1), "larger than"),
        ];
        for (text, want) in cases {
            let err = FamilyList::parse(&text).unwrap_err();
            assert!(err.message.contains(want), "{want}: {err}");
        }
        assert!(FamilyList::parse("schema = 1\n").unwrap().is_empty());
    }

    #[test]
    fn merge_keeps_ids_unique_and_the_cap() {
        let a = TlshDigest::compute(&noise(11, 4096)).unwrap();
        let b = TlshDigest::compute(&noise(12, 4096)).unwrap();
        let mut list =
            FamilyList::parse(&format!("schema = 1\n{}", entry("F-1", a.as_str(), ""))).unwrap();
        let clash =
            FamilyList::parse(&format!("schema = 1\n{}", entry("F-1", b.as_str(), ""))).unwrap();
        let err = list.merge(clash).unwrap_err();
        assert_eq!(err.entry, Some(1));
        assert_eq!(list.len(), 1, "unchanged on error");
        list.merge(
            FamilyList::parse(&format!("schema = 1\n{}", entry("F-2", b.as_str(), ""))).unwrap(),
        )
        .unwrap();
        assert_eq!(list.len(), 2);
        let mut full = FamilyList {
            entries: vec![list.entries()[0].clone(); MAX_FAMILY_ENTRIES],
        };
        assert!(
            full.merge(list.clone())
                .unwrap_err()
                .message
                .contains("more than")
        );
    }
}
