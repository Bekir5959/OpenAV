// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Feature sets and statement evaluation with capa's semantics (Phase 6.5 WP D, D-114).
//!
//! A [`FeatureSet`] maps each present feature to its set of locations (capa `FeatureSet =
//! dict[Feature, set[Address]]`). Evaluation follows `capa/engine.py` with short-circuiting
//! (the mode capa uses to decide whether a rule matches): `and` of nothing is true, `or` of
//! nothing false, `N or more` is true once N children held (never for no children), a
//! `count` is the number of distinct locations of exactly that feature (`min == 0` with no
//! location is true), `substring` and regex search every string feature, `bytes` matches a
//! present byte feature that starts with it, and `os: any` matches every OS (in either
//! direction). Every evaluation step is counted against a work limit.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

/// Where a feature was found (capa `Address`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Loc {
    /// Global and match features of the file scope (`NO_ADDRESS`).
    NoAddress,
    /// A file offset (strings).
    File(u64),
    /// A virtual address (imports, exports, sections).
    Va(u64),
    /// The n-th call of the emulation trace (capa `DynamicCallAddress`: every call is its own
    /// location, also when two calls come from the same instruction).
    Call(u32),
}

/// A feature as it is present in a feature set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    /// An API name (without DLL; with and without the `A`/`W` suffix).
    Api(String),
    /// A string.
    String(String),
    /// A byte sequence (call arguments; not fed today).
    Bytes(Vec<u8>),
    /// A number (call arguments; not fed today).
    Number(i128),
    /// A section name.
    Section(String),
    /// An import (`dll.name`, `name`, `dll.#ordinal`, with and without `A`/`W`).
    Import(String),
    /// An export.
    Export(String),
    /// The OS.
    Os(String),
    /// The architecture.
    Arch(String),
    /// The file format.
    Format(String),
    /// A matched rule name or one of its namespaces.
    Match(String),
    /// Never present: the child of `count(substring(…))` / `count(string(/re/))`, whose count
    /// is always 0 in capa (the feature kinds differ from `string`).
    Never(String),
}

/// A compiled statement.
#[derive(Debug, Clone)]
pub enum Expr {
    /// All children.
    And(Vec<Expr>),
    /// Any child.
    Or(Vec<Expr>),
    /// Not the child.
    Not(Box<Expr>),
    /// At least N children (short-circuit semantics).
    Some(i128, Vec<Expr>),
    /// `count(…)` in `[min, max]`.
    Range(Key, i128, i128),
    /// The feature is present.
    Has(Key),
    /// `os` (with `any`).
    Os(String),
    /// A `substring` / regex predicate (index into the rule set's predicates).
    Pred(usize),
    /// `bytes` prefix.
    BytesPrefix(Vec<u8>),
}

/// The evaluation work limit was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exhausted;

/// One `substring` or regex predicate.
#[derive(Debug)]
pub enum Predicate {
    /// Python `needle in haystack`.
    Substring(String),
    /// `re.search` with `DOTALL` (and `IGNORECASE` for `/i`).
    Regex(regex::Regex),
    /// The same, compiled when it is first tested (the rules compiled into the program, whose
    /// patterns the combined set has already compiled; D-241).
    Deferred(DeferredRegex),
}

impl Predicate {
    /// Whether the predicate holds for `s`.
    #[must_use]
    pub fn test(&self, s: &str) -> bool {
        match self {
            Self::Substring(needle) => s.contains(needle.as_str()),
            Self::Regex(re) => re.is_match(s),
            Self::Deferred(re) => re.regex().is_some_and(|re| re.is_match(s)),
        }
    }
}

/// A regex predicate that is compiled on first use, with the builder every regex predicate is
/// compiled with ([`super::ruleset::compile_regex`]).
#[derive(Debug)]
pub struct DeferredRegex {
    pattern: String,
    compiled: OnceLock<Option<regex::Regex>>,
}

impl DeferredRegex {
    /// A predicate for the Rust pattern `pattern`.
    #[must_use]
    pub const fn new(pattern: String) -> Self {
        Self {
            pattern,
            compiled: OnceLock::new(),
        }
    }

    /// The compiled regex; `None` when the pattern does not compile within the size limit (it
    /// then matches nothing; a test compiles every pattern of the bundled rules).
    #[must_use]
    pub fn regex(&self) -> Option<&regex::Regex> {
        self.compiled
            .get_or_init(|| super::ruleset::compile_regex(&self.pattern).ok())
            .as_ref()
    }
}

/// Features and their locations.
#[derive(Debug, Clone, Default)]
pub struct FeatureSet {
    map: HashMap<Key, BTreeSet<Loc>>,
    /// Predicate results over all strings of the scope, when they were computed in bulk (the
    /// file scope, whose strings are not stored); otherwise the predicates search the string
    /// features of `map`.
    preds: Option<Vec<bool>>,
}

impl FeatureSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `key` at `loc`.
    pub fn insert(&mut self, key: Key, loc: Loc) {
        self.map.entry(key).or_default().insert(loc);
    }

    /// Adds `key` with no location (capa's file-scope `NO_ADDRESS` features: present, count 0).
    pub fn insert_present(&mut self, key: Key) {
        self.map.entry(key).or_default();
    }

    /// Merges `other` into `self` (set union per feature).
    pub fn merge(&mut self, other: &Self) {
        for (k, locs) in &other.map {
            self.map
                .entry(k.clone())
                .or_default()
                .extend(locs.iter().copied());
        }
    }

    /// Sets the bulk predicate results.
    pub fn set_predicates(&mut self, preds: Vec<bool>) {
        self.preds = Some(preds);
    }

    /// Whether `key` is present.
    #[must_use]
    pub fn contains(&self, key: &Key) -> bool {
        self.map.contains_key(key)
    }

    /// Number of distinct locations of `key`.
    #[must_use]
    pub fn count(&self, key: &Key) -> usize {
        self.map.get(key).map_or(0, BTreeSet::len)
    }
}

/// Evaluates statements against feature sets, counting work.
#[derive(Debug)]
pub struct Evaluator<'p> {
    predicates: &'p [Predicate],
    work: u64,
    max_work: u64,
}

impl<'p> Evaluator<'p> {
    /// A new evaluator with a work limit (statement evaluations).
    #[must_use]
    pub const fn new(predicates: &'p [Predicate], max_work: u64) -> Self {
        Self {
            predicates,
            work: 0,
            max_work,
        }
    }

    /// Evaluates `e` against `set`.
    ///
    /// # Errors
    /// [`Exhausted`] when the work limit is reached.
    pub fn eval(&mut self, e: &Expr, set: &FeatureSet) -> Result<bool, Exhausted> {
        self.work = self.work.saturating_add(1);
        if self.work > self.max_work {
            return Err(Exhausted);
        }
        Ok(match e {
            Expr::And(kids) => {
                for k in kids {
                    if !self.eval(k, set)? {
                        return Ok(false);
                    }
                }
                true
            }
            Expr::Or(kids) => {
                for k in kids {
                    if self.eval(k, set)? {
                        return Ok(true);
                    }
                }
                false
            }
            Expr::Not(k) => !self.eval(k, set)?,
            Expr::Some(n, kids) => {
                let mut satisfied: i128 = 0;
                for k in kids {
                    if self.eval(k, set)? {
                        satisfied = satisfied.saturating_add(1);
                    }
                    if satisfied >= *n {
                        return Ok(true);
                    }
                }
                false
            }
            Expr::Range(key, min, max) => {
                let count = i128::try_from(set.count(key)).unwrap_or(i128::MAX);
                (*min == 0 && count == 0) || (*min <= count && count <= *max)
            }
            Expr::Has(key) => set.contains(key),
            Expr::Os(wanted) => set.map.keys().any(
                |k| matches!(k, Key::Os(os) if wanted == "any" || os == "any" || os == wanted),
            ),
            Expr::Pred(id) => match &set.preds {
                Some(bulk) => bulk.get(*id).copied().unwrap_or(false),
                None => self.predicates.get(*id).is_some_and(|p| {
                    set.map
                        .keys()
                        .any(|k| matches!(k, Key::String(s) if p.test(s)))
                }),
            },
            Expr::BytesPrefix(wanted) => set
                .map
                .keys()
                .any(|k| matches!(k, Key::Bytes(b) if b.starts_with(wanted))),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(keys: &[(Key, &[Loc])]) -> FeatureSet {
        let mut s = FeatureSet::new();
        for (k, locs) in keys {
            if locs.is_empty() {
                s.insert_present(k.clone());
            }
            for l in *locs {
                s.insert(k.clone(), *l);
            }
        }
        s
    }

    fn api(s: &str) -> Key {
        Key::Api(s.into())
    }

    #[test]
    fn statements_follow_capa_short_circuit_semantics() {
        let preds = [];
        let mut ev = Evaluator::new(&preds, 10_000);
        let s = set(&[(api("A"), &[Loc::Call(0)]), (api("B"), &[Loc::Call(1)])]);
        let has = |k: &str| Expr::Has(api(k));
        assert!(ev.eval(&Expr::And(vec![]), &s).unwrap());
        assert!(!ev.eval(&Expr::Or(vec![]), &s).unwrap());
        assert!(ev.eval(&Expr::And(vec![has("A"), has("B")]), &s).unwrap());
        assert!(!ev.eval(&Expr::And(vec![has("A"), has("C")]), &s).unwrap());
        assert!(ev.eval(&Expr::Or(vec![has("C"), has("B")]), &s).unwrap());
        assert!(!ev.eval(&Expr::Not(Box::new(has("A"))), &s).unwrap());
        assert!(ev.eval(&Expr::Not(Box::new(has("C"))), &s).unwrap());
        assert!(
            ev.eval(&Expr::Some(2, vec![has("A"), has("C"), has("B")]), &s)
                .unwrap()
        );
        assert!(
            !ev.eval(&Expr::Some(2, vec![has("A"), has("C")]), &s)
                .unwrap()
        );
        // `optional` (0 or more) holds with at least one child, not with none.
        assert!(ev.eval(&Expr::Some(0, vec![has("C")]), &s).unwrap());
        assert!(!ev.eval(&Expr::Some(0, vec![]), &s).unwrap());
    }

    #[test]
    fn counts_are_distinct_locations() {
        let preds = [];
        let mut ev = Evaluator::new(&preds, 10_000);
        let s = set(&[
            (api("A"), &[Loc::Call(0), Loc::Call(1), Loc::Call(1)]),
            (Key::Os("windows".into()), &[]),
        ]);
        assert!(ev.eval(&Expr::Range(api("A"), 2, 2), &s).unwrap());
        assert!(!ev.eval(&Expr::Range(api("A"), 3, 10), &s).unwrap());
        assert!(ev.eval(&Expr::Range(api("Z"), 0, 0), &s).unwrap());
        assert!(!ev.eval(&Expr::Range(api("Z"), 1, 5), &s).unwrap());
        // `min == 0` with no location is true even when the maximum is negative (capa).
        assert!(ev.eval(&Expr::Range(api("Z"), 0, -1), &s).unwrap());
        // A present feature without locations has count 0.
        assert!(
            ev.eval(&Expr::Range(Key::Os("windows".into()), 0, 0), &s)
                .unwrap()
        );
        assert!(
            !ev.eval(&Expr::Range(Key::Never("x".into()), 1, 1), &s)
                .unwrap()
        );
    }

    #[test]
    fn os_any_strings_and_bytes() {
        let preds = [
            Predicate::Substring("ell".into()),
            Predicate::Regex(regex::RegexBuilder::new("(?i)^HE.LO$").build().unwrap()),
        ];
        let mut ev = Evaluator::new(&preds, 10_000);
        let s = set(&[
            (Key::Os("windows".into()), &[]),
            (Key::String("hello".into()), &[Loc::File(4)]),
            (Key::Bytes(vec![1, 2, 3]), &[Loc::Call(0)]),
        ]);
        assert!(ev.eval(&Expr::Os("windows".into()), &s).unwrap());
        assert!(ev.eval(&Expr::Os("any".into()), &s).unwrap());
        assert!(!ev.eval(&Expr::Os("linux".into()), &s).unwrap());
        assert!(
            !ev.eval(&Expr::Os("any".into()), &FeatureSet::new())
                .unwrap()
        );
        let any_os = set(&[(Key::Os("any".into()), &[])]);
        assert!(ev.eval(&Expr::Os("linux".into()), &any_os).unwrap());
        assert!(ev.eval(&Expr::Pred(0), &s).unwrap());
        assert!(ev.eval(&Expr::Pred(1), &s).unwrap());
        assert!(!ev.eval(&Expr::Pred(0), &FeatureSet::new()).unwrap());
        assert!(ev.eval(&Expr::BytesPrefix(vec![1, 2]), &s).unwrap());
        assert!(!ev.eval(&Expr::BytesPrefix(vec![2]), &s).unwrap());
        assert!(!ev.eval(&Expr::BytesPrefix(vec![1, 2, 3, 4]), &s).unwrap());
        // Bulk results take precedence.
        let mut bulk = FeatureSet::new();
        bulk.set_predicates(vec![false, true]);
        assert!(!ev.eval(&Expr::Pred(0), &bulk).unwrap());
        assert!(ev.eval(&Expr::Pred(1), &bulk).unwrap());
    }

    #[test]
    fn work_is_bounded() {
        let preds = [];
        let mut ev = Evaluator::new(&preds, 3);
        let s = FeatureSet::new();
        let e = Expr::And(vec![Expr::Not(Box::new(Expr::Has(api("A")))); 5]);
        assert_eq!(ev.eval(&e, &s), Err(Exhausted));
    }
}
