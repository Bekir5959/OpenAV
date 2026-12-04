// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Loading a capa rule set: subscope extraction, dependencies, the supported subset and the
//! matching of the file, call and span-of-calls scopes (Phase 6.5 WP D, D-114).
//!
//! **Exactness.** A rule is evaluated at each scope capa evaluates it at (its static and its
//! dynamic scope) that this matcher can feed exactly: `file` (the static facts of a PE object),
//! `call` and `span of calls` (the emulation trace). At a scope it is *exact* when every
//! feature capa could see there is fed here too and every rule it depends on contributes
//! exactly the matches capa's would:
//! - every feature kind of the rule is in tier 1 (else the rule is not matched at all);
//! - at `call` / `span of calls`: no `string`, `substring`, regex, `number` or `bytes` (call
//!   arguments, which the trace does not carry);
//! - at `call`: every dependency evaluated at `call` is exact there; at `span of calls`: every
//!   dependency evaluated at `call` or `span of calls` is exact there;
//! - at `file`: every scope of every dependency is one of the three and exact (capa feeds the
//!   matches of all lower scopes — functions, basic blocks, instructions, threads, processes —
//!   into the file scope; a dependency on any of those cannot be reproduced).
//!
//! A rule that is exact at no scope is listed in the [`LoadReport`] with the first reason.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

use super::matcher::{DeferredRegex, Evaluator, Exhausted, Expr, FeatureSet, Key, Loc, Predicate};
use super::rule::{self, Feature, Meta, Node, ParsedRule, Scope, Scopes};
use super::yaml;

/// Largest rule file.
pub const MAX_RULE_BYTES: usize = 256 * 1024;
/// Most rule files in one set.
pub const MAX_RULE_FILES: usize = 8192;
/// Most rules after subscope extraction.
pub const MAX_RULES: usize = 65_536;
/// Compiled-size limit of one regex (the `regex` crate's `size_limit`).
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Compiled-size limit of the combined string-predicate set.
/// Rule dependencies (edges of the dependency graph) the whole set keeps at most (D-258).
pub const MAX_DEPENDENCY_EDGES: usize = 1_000_000;
const REGEX_SET_SIZE_LIMIT: usize = 64 << 20;
/// capa `SPAN_SIZE`: a span of calls is the 20 calls up to each call.
pub const SPAN_SIZE: usize = 20;

/// The scopes this matcher evaluates, in reporting order.
pub const MATCHED_SCOPES: [Scope; 3] = [Scope::File, Scope::Call, Scope::SpanOfCalls];

const fn slot(scope: Scope) -> Option<usize> {
    match scope {
        Scope::File => Some(0),
        Scope::Call => Some(1),
        Scope::SpanOfCalls => Some(2),
        _ => None,
    }
}

/// Why a rule is not matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// capa would refuse the rule (or the YAML could not be loaded).
    Invalid(String),
    /// A feature kind outside tier 1 (`mnemonic`, `characteristic: loop`, …).
    Feature(String),
    /// A regex the `regex` crate does not compile (syntax or size).
    Regex(String),
    /// A `match` target that is neither a loaded rule nor a namespace.
    MissingDependency(String),
    /// The rule is part of, or depends on, a dependency cycle.
    Cycle,
    /// A rule with the same name was loaded before.
    Duplicate,
    /// Neither scope is `file`, `call` or `span of calls`.
    Scope(String),
    /// A call-argument feature at `call` / `span of calls`.
    CallArguments(String),
    /// A dependency is not exact where it is needed.
    Dependency {
        /// The dependency.
        rule: String,
        /// The scope where it is needed.
        scope: Scope,
    },
    /// The reason of one of the rule's own subscopes.
    Subscope(Scope, Box<SkipReason>),
}

impl SkipReason {
    /// The counting category (`feature mnemonic`, `scope function/unsupported`, …).
    #[must_use]
    pub fn category(&self) -> String {
        match self {
            Self::Invalid(_) => "invalid".into(),
            Self::Feature(kind) => format!("feature {kind}"),
            Self::Regex(_) => "regex".into(),
            Self::MissingDependency(_) => "missing dependency".into(),
            Self::Cycle => "dependency cycle".into(),
            Self::Duplicate => "duplicate name".into(),
            Self::Scope(s) => format!("scope {s}"),
            Self::CallArguments(kind) => format!("call argument {kind}"),
            Self::Dependency { .. } => "dependency".into(),
            Self::Subscope(_, inner) => inner.category(),
        }
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "invalid rule: {why}"),
            Self::Feature(kind) => write!(f, "unsupported feature `{kind}`"),
            Self::Regex(why) => write!(f, "regex not supported: {why}"),
            Self::MissingDependency(name) => write!(f, "depends on missing rule `{name}`"),
            Self::Cycle => f.write_str("part of or depends on a dependency cycle"),
            Self::Duplicate => f.write_str("duplicate rule name"),
            Self::Scope(s) => write!(f, "no supported scope ({s})"),
            Self::CallArguments(kind) => write!(
                f,
                "`{kind}` at call scope needs call arguments (the emulation trace has none)"
            ),
            Self::Dependency { rule, scope } => write!(
                f,
                "depends on `{rule}`, which is not matched exactly at {} scope",
                scope.as_str()
            ),
            Self::Subscope(scope, inner) => {
                write!(f, "{inner} (in a `{}` subscope)", scope.as_str())
            }
        }
    }
}

/// A rule that is not matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRule {
    /// Rule file path (relative to the set's root).
    pub path: String,
    /// Rule name, when the file could be parsed that far.
    pub name: Option<String>,
    /// Why.
    pub reason: SkipReason,
}

/// What loading a rule set found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadReport {
    /// Rule files.
    pub files: usize,
    /// Rules matched at one scope or more.
    pub supported: usize,
    /// Rules matched at `file` scope.
    pub file_scope: usize,
    /// Rules matched at `call` scope.
    pub call_scope: usize,
    /// Rules matched at `span of calls` scope.
    pub span_scope: usize,
    /// Every rule that is not matched, in path order, with its first reason.
    pub skipped: Vec<SkippedRule>,
    /// Notes about the set as a whole (empty when everything was built): e.g. the combined
    /// regex set could not be built and the regex predicates are tested one by one instead
    /// (same results, slower).
    pub notes: Vec<String>,
}

impl LoadReport {
    /// Number of skipped rules per [`SkipReason::category`].
    #[must_use]
    pub fn skipped_by_category(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for s in &self.skipped {
            let n = out.entry(s.reason.category()).or_insert(0usize);
            *n = n.saturating_add(1);
        }
        out
    }
}

/// One rule after loading (top-level rules first, then the extracted subscope rules).
#[derive(Debug)]
pub struct RuleInfo {
    /// Name (`parent/subscope-N` for an extracted subscope).
    pub name: String,
    /// Namespace.
    pub namespace: Option<String>,
    /// Scopes.
    pub scopes: Scopes,
    /// Metadata.
    pub meta: Meta,
    /// File path.
    pub path: String,
    /// The rule this subscope was extracted from.
    pub parent: Option<usize>,
    /// Compiled statement (`None` when the rule has an own issue).
    pub expr: Option<Expr>,
    /// Direct dependencies (resolved `match` targets).
    pub deps: Vec<usize>,
    /// Exact at `file`, `call`, `span of calls`.
    pub exact: [bool; 3],
    /// Reported when it matches (not `lib`, not a subscope, not `internal/`).
    pub reportable: bool,
}

impl RuleInfo {
    /// The scopes where the rule is matched.
    #[must_use]
    pub fn matched_scopes(&self) -> Vec<Scope> {
        MATCHED_SCOPES
            .iter()
            .copied()
            .filter(|s| slot(*s).and_then(|i| self.exact.get(i).copied()) == Some(true))
            .collect()
    }
}

/// The loaded set.
#[derive(Debug)]
pub struct Inner {
    /// Every rule.
    pub rules: Vec<RuleInfo>,
    /// String predicates.
    pub predicates: Vec<Predicate>,
    /// All predicates in one set, for the bulk pass over the file strings.
    pub predicate_set: Option<regex::RegexSet>,
    /// Exact strings used by rules matched at `file` scope.
    pub wanted_strings: HashSet<String>,
    /// Evaluation order (dependencies first) per scope.
    pub order: [Vec<usize>; 3],
    /// The load report.
    pub report: LoadReport,
}

/// When the regex predicates of a rule set are compiled one by one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegexCheck {
    /// While loading: a pattern that does not compile within [`REGEX_SIZE_LIMIT`] is the
    /// issue of its rule ([`SkipReason::Regex`]).
    AtLoad,
    /// On first use ([`DeferredRegex`]); loading compiles the patterns in the combined set
    /// only.
    OnUse,
}

/// Loads the rule set from `(path, text)` sources. Never fails: rules that cannot be loaded or
/// matched are listed in the report.
#[must_use]
pub fn build(sources: Vec<(String, String)>) -> Inner {
    build_with(sources, RegexCheck::AtLoad)
}

/// [`build`] for the rules compiled into the program (D-241). Compiling every regex on its
/// own allocates and frees some 200 MB for the vendored rules (each compilation starts with
/// fresh caches), only to be told what the test
/// `bundled_rules_load_the_same_with_every_regex_checked_at_load` already asserts for these
/// rule files: every pattern compiles within [`REGEX_SIZE_LIMIT`]. So the patterns are compiled
/// once, together, in the combined set, and one by one only where a predicate is tested
/// outside the set. If the set does not build (a pattern with a syntax error, or the whole
/// over its size limit), the sources are loaded again exactly as [`build`] loads them, so a
/// broken pattern is still the reported issue of its rule.
#[must_use]
pub fn build_bundled(sources: Vec<(String, String)>) -> Inner {
    let deferred = build_with(sources.clone(), RegexCheck::OnUse);
    if deferred.predicate_set.is_some() {
        deferred
    } else {
        build_with(sources, RegexCheck::AtLoad)
    }
}

/// Compiles one regex predicate from its Rust pattern ([`regex_pattern`]).
///
/// # Errors
/// A pattern the `regex` crate refuses, or one larger than [`REGEX_SIZE_LIMIT`] when compiled.
pub fn compile_regex(pattern: &str) -> Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(pattern)
        .dot_matches_new_line(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
}

fn build_with(mut sources: Vec<(String, String)>, check: RegexCheck) -> Inner {
    sources.sort_by(|a, b| a.0.cmp(&b.0));
    let mut report = LoadReport {
        files: sources.len(),
        ..LoadReport::default()
    };
    let mut skipped_files = Vec::new();
    if sources.len() > MAX_RULE_FILES {
        for (path, _) in sources.drain(MAX_RULE_FILES..) {
            skipped_files.push(SkippedRule {
                path,
                name: None,
                reason: SkipReason::Invalid(format!("more than {MAX_RULE_FILES} rule files")),
            });
        }
    }
    let mut rules: Vec<RuleInfo> = Vec::new();
    let mut roots: Vec<Node> = Vec::new();
    let mut by_name: HashMap<String, usize> = HashMap::new();
    let mut top_level: Vec<(usize, String)> = Vec::new();
    for (path, text) in sources {
        let parsed = if text.len() > MAX_RULE_BYTES {
            Err(format!("rule file larger than {MAX_RULE_BYTES} bytes"))
        } else {
            yaml::load(&text).and_then(|doc| rule::parse_rule(&doc))
        };
        match parsed {
            Err(why) => skipped_files.push(SkippedRule {
                path,
                name: None,
                reason: SkipReason::Invalid(why),
            }),
            Ok(parsed) if by_name.contains_key(&parsed.name) => skipped_files.push(SkippedRule {
                path,
                name: Some(parsed.name),
                reason: SkipReason::Duplicate,
            }),
            Ok(parsed) => {
                let idx = rules.len();
                by_name.insert(parsed.name.clone(), idx);
                top_level.push((idx, path.clone()));
                push_rule(&mut rules, &mut roots, parsed, path, None);
            }
        }
    }
    // Subscope extraction (capa `extract_subscope_rules`), breadth-first over new rules.
    let mut i = 0;
    while i < rules.len() && rules.len() < MAX_RULES {
        let mut root = std::mem::replace(
            roots.get_mut(i).map_or(&mut Node::And(Vec::new()), |r| r),
            Node::And(Vec::new()),
        );
        let mut counter = 0usize;
        extract_subscopes(
            &mut root,
            i,
            &mut rules,
            &mut roots,
            &mut by_name,
            &mut counter,
        );
        if let Some(slot) = roots.get_mut(i) {
            *slot = root;
        }
        i = i.saturating_add(1);
    }
    let mut namespaces: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, r) in rules.iter().enumerate() {
        let mut ns = r.namespace.clone();
        while let Some(n) = ns.filter(|n| !n.is_empty()) {
            namespaces.entry(n.clone()).or_default().push(idx);
            ns = n.rsplit_once('/').map(|(head, _)| head.to_owned());
        }
    }

    // Own issues, dependencies, compiled statements.
    let mut predicates: Vec<Predicate> = Vec::new();
    let mut pred_ids: HashMap<(bool, String), usize> = HashMap::new();
    let mut set_patterns: Vec<String> = Vec::new();
    let mut own_issue: Vec<Option<SkipReason>> = Vec::with_capacity(rules.len());
    let mut dependency_edges: usize = 0;
    for (idx, root) in roots.iter().enumerate() {
        let mut features = Vec::new();
        collect_features(root, &mut features);
        let mut issue = features
            .iter()
            .find(|f| !f.tier1())
            .map(|f| SkipReason::Feature(f.kind()));
        let mut deps = Vec::new();
        for f in &features {
            if let Feature::Match(target) = f {
                if let Some(members) = namespaces.get(target) {
                    deps.extend(members.iter().copied());
                } else if let Some(d) = by_name.get(target) {
                    deps.push(*d);
                } else if issue.is_none() {
                    issue = Some(SkipReason::MissingDependency(target.clone()));
                }
            }
        }
        deps.sort_unstable();
        deps.dedup();
        // Namespace matches can multiply into rules × rules edges; the whole set keeps at most
        // MAX_DEPENDENCY_EDGES, a rule beyond that is skipped as invalid (D-258).
        if dependency_edges.saturating_add(deps.len()) > MAX_DEPENDENCY_EDGES {
            if issue.is_none() {
                issue = Some(SkipReason::Invalid(format!(
                    "the rule set exceeds {MAX_DEPENDENCY_EDGES} rule dependencies"
                )));
            }
            deps.clear();
        }
        dependency_edges = dependency_edges.saturating_add(deps.len());
        let mut expr = None;
        if issue.is_none() {
            let mut compiler = Compiler {
                predicates: &mut predicates,
                ids: &mut pred_ids,
                patterns: &mut set_patterns,
                check,
            };
            match compiler.compile(root) {
                Ok(e) => expr = Some(e),
                Err(why) => issue = Some(SkipReason::Regex(why)),
            }
        }
        if let Some(r) = rules.get_mut(idx) {
            r.deps = deps;
            r.expr = expr;
        }
        own_issue.push(issue);
    }

    // Topological order (Kahn); what is left is in or behind a cycle.
    let n = rules.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, r) in rules.iter().enumerate() {
        for &d in &r.deps {
            if let (Some(deg), Some(list)) = (indegree.get_mut(idx), dependents.get_mut(d)) {
                *deg = deg.saturating_add(1);
                list.push(idx);
            }
        }
    }
    let mut queue: VecDeque<usize> = (0..n).filter(|i| indegree.get(*i) == Some(&0)).collect();
    let mut topo = Vec::with_capacity(n);
    while let Some(i) = queue.pop_front() {
        topo.push(i);
        for &d in dependents.get(i).map_or(&[][..], Vec::as_slice) {
            if let Some(deg) = indegree.get_mut(d) {
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    queue.push_back(d);
                }
            }
        }
    }
    let mut in_topo = vec![false; n];
    for &i in &topo {
        if let Some(t) = in_topo.get_mut(i) {
            *t = true;
        }
    }

    // Exactness per scope, dependencies first; the first reason per rule and scope.
    let mut scope_reason: Vec<[Option<SkipReason>; 3]> = vec![[None, None, None]; n];
    for &i in &topo {
        let Some(r) = rules.get(i) else { continue };
        let issue = own_issue.get(i).cloned().flatten();
        let mut exact = [false; 3];
        let mut reasons: [Option<SkipReason>; 3] = [None, None, None];
        let evaluated = r.scopes.evaluated();
        for scope in MATCHED_SCOPES {
            let Some(s) = slot(scope) else { continue };
            if !evaluated.contains(&scope) {
                continue;
            }
            let why = issue
                .clone()
                .or_else(|| call_argument(&roots, i, scope))
                .or_else(|| dependency_problem(&rules, &scope_reason, i, scope));
            match why {
                None => {
                    if let Some(e) = exact.get_mut(s) {
                        *e = true;
                    }
                }
                Some(why) => {
                    if let Some(slot) = reasons.get_mut(s) {
                        *slot = Some(why);
                    }
                }
            }
        }
        if let Some(r) = rules.get_mut(i) {
            r.exact = exact;
        }
        if let Some(slot) = scope_reason.get_mut(i) {
            *slot = reasons;
        }
    }

    // Report.
    for (idx, path) in &top_level {
        let Some(r) = rules.get(*idx) else { continue };
        let scopes = r.matched_scopes();
        if !scopes.is_empty() {
            report.supported = report.supported.saturating_add(1);
            for s in scopes {
                match s {
                    Scope::File => report.file_scope = report.file_scope.saturating_add(1),
                    Scope::Call => report.call_scope = report.call_scope.saturating_add(1),
                    _ => report.span_scope = report.span_scope.saturating_add(1),
                }
            }
            continue;
        }
        let issue = own_issue.get(*idx).cloned().flatten();
        let reason = if let Some(issue) = issue {
            issue
        } else if !in_topo.get(*idx).copied().unwrap_or(false) {
            SkipReason::Cycle
        } else if !r.scopes.evaluated().iter().any(|s| slot(*s).is_some()) {
            SkipReason::Scope(format!(
                "{}/{}",
                r.scopes.static_scope.map_or("unsupported", Scope::as_str),
                r.scopes.dynamic_scope.map_or("unsupported", Scope::as_str)
            ))
        } else {
            scope_reason
                .get(*idx)
                .and_then(|rs| rs.iter().flatten().next().cloned())
                .unwrap_or(SkipReason::Cycle)
        };
        report.skipped.push(SkippedRule {
            path: path.clone(),
            name: Some(r.name.clone()),
            reason,
        });
    }
    report.skipped.extend(skipped_files);
    report.skipped.sort_by(|a, b| a.path.cmp(&b.path));

    let order = MATCHED_SCOPES.map(|scope| {
        let s = slot(scope).unwrap_or(0);
        topo.iter()
            .copied()
            .filter(|i| {
                rules
                    .get(*i)
                    .is_some_and(|r| r.exact.get(s).copied().unwrap_or(false))
            })
            .collect::<Vec<_>>()
    });
    let mut wanted_strings = HashSet::new();
    for &i in order.first().map_or(&[][..], Vec::as_slice) {
        if let Some(e) = rules.get(i).and_then(|r| r.expr.as_ref()) {
            collect_strings(e, &mut wanted_strings);
        }
    }
    let predicate_set = match regex::RegexSetBuilder::new(&set_patterns)
        .dot_matches_new_line(true)
        .size_limit(REGEX_SET_SIZE_LIMIT)
        .build()
    {
        Ok(set) => Some(set),
        Err(e) => {
            // Never silent: the predicates still work one by one, and the report says so.
            let why: String = e.to_string().chars().take(200).collect();
            report.notes.push(format!(
                "the combined regex set was not built ({why}); regex predicates are tested one \
                 by one"
            ));
            None
        }
    };
    Inner {
        rules,
        predicates,
        predicate_set,
        wanted_strings,
        order,
        report,
    }
}

fn push_rule(
    rules: &mut Vec<RuleInfo>,
    roots: &mut Vec<Node>,
    parsed: ParsedRule,
    path: String,
    parent: Option<usize>,
) {
    let reportable = parent.is_none()
        && !parsed.meta.lib
        && !parsed
            .namespace
            .as_deref()
            .is_some_and(|n| n == "internal" || n.starts_with("internal/"));
    rules.push(RuleInfo {
        name: parsed.name,
        namespace: parsed.namespace,
        scopes: parsed.scopes,
        meta: parsed.meta,
        path,
        parent,
        expr: None,
        deps: Vec::new(),
        exact: [false; 3],
        reportable,
    });
    roots.push(parsed.root);
}

/// Replaces every subscope below `node` by a `match` of a new rule with that single scope.
fn extract_subscopes(
    node: &mut Node,
    owner: usize,
    rules: &mut Vec<RuleInfo>,
    roots: &mut Vec<Node>,
    by_name: &mut HashMap<String, usize>,
    counter: &mut usize,
) {
    let children: Vec<&mut Node> = match node {
        Node::And(kids) | Node::Or(kids) | Node::Some(_, kids) => kids.iter_mut().collect(),
        Node::Not(kid) => vec![kid.as_mut()],
        Node::Subscope(..) | Node::Range(..) | Node::Feature(_) => Vec::new(),
    };
    for child in children {
        if let Node::Subscope(scope, inner) = child {
            if rules.len() >= MAX_RULES {
                // The match stays unresolved: the owner is reported with a missing dependency.
                *child = Node::Feature(Feature::Match(String::from("<too many rules>")));
                continue;
            }
            let scope = *scope;
            let inner = std::mem::replace(inner.as_mut(), Node::And(Vec::new()));
            let (owner_name, path) = rules
                .get(owner)
                .map_or((String::new(), String::new()), |r| {
                    (r.name.clone(), r.path.clone())
                });
            let mut name;
            loop {
                *counter = counter.saturating_add(1);
                name = format!("{owner_name}/subscope-{counter}");
                if !by_name.contains_key(&name) {
                    break;
                }
            }
            let is_static = matches!(
                scope,
                Scope::Function | Scope::BasicBlock | Scope::Instruction
            );
            let scopes = Scopes {
                static_scope: is_static.then_some(scope),
                dynamic_scope: (!is_static).then_some(scope),
            };
            by_name.insert(name.clone(), rules.len());
            let parsed = ParsedRule {
                name: name.clone(),
                namespace: None,
                scopes,
                meta: Meta {
                    lib: true,
                    ..Meta::default()
                },
                root: inner,
            };
            push_rule(rules, roots, parsed, path, Some(owner));
            *child = Node::Feature(Feature::Match(name));
        } else {
            extract_subscopes(child, owner, rules, roots, by_name, counter);
        }
    }
}

fn collect_features<'n>(node: &'n Node, out: &mut Vec<&'n Feature>) {
    match node {
        Node::And(kids) | Node::Or(kids) | Node::Some(_, kids) => {
            for k in kids {
                collect_features(k, out);
            }
        }
        Node::Not(kid) | Node::Subscope(_, kid) => collect_features(kid, out),
        Node::Range(f, ..) | Node::Feature(f) => out.push(f),
    }
}

fn collect_strings(e: &Expr, out: &mut HashSet<String>) {
    match e {
        Expr::And(kids) | Expr::Or(kids) | Expr::Some(_, kids) => {
            for k in kids {
                collect_strings(k, out);
            }
        }
        Expr::Not(k) => collect_strings(k, out),
        Expr::Has(Key::String(s)) | Expr::Range(Key::String(s), ..) => {
            out.insert(s.clone());
        }
        _ => {}
    }
}

/// A call-argument feature of rule `i` at `call` / `span of calls`.
fn call_argument(roots: &[Node], i: usize, scope: Scope) -> Option<SkipReason> {
    if !matches!(scope, Scope::Call | Scope::SpanOfCalls) {
        return None;
    }
    let mut features = Vec::new();
    collect_features(roots.get(i)?, &mut features);
    features
        .iter()
        .find(|f| {
            matches!(
                f,
                Feature::String(_)
                    | Feature::Substring(_)
                    | Feature::Regex(_)
                    | Feature::Number(_)
                    | Feature::Bytes(_)
            )
        })
        .map(|f| SkipReason::CallArguments(f.kind()))
}

/// The first dependency of rule `i` that does not contribute exactly at `scope`.
fn dependency_problem(
    rules: &[RuleInfo],
    reasons: &[[Option<SkipReason>; 3]],
    i: usize,
    scope: Scope,
) -> Option<SkipReason> {
    let r = rules.get(i)?;
    for &d in &r.deps {
        let dep = rules.get(d)?;
        let needed: Vec<Scope> = match scope {
            Scope::Call => vec![Scope::Call],
            Scope::SpanOfCalls => vec![Scope::Call, Scope::SpanOfCalls],
            _ => dep.scopes.evaluated(),
        };
        for s in dep.scopes.evaluated() {
            if !needed.contains(&s) {
                continue;
            }
            let ok = slot(s).and_then(|k| dep.exact.get(k).copied()) == Some(true);
            if ok {
                continue;
            }
            if dep.parent == Some(i) {
                let inner = slot(s)
                    .and_then(|k| reasons.get(d).and_then(|rs| rs.get(k)).cloned().flatten())
                    .unwrap_or_else(|| {
                        SkipReason::Scope(format!(
                            "{}/{}",
                            dep.scopes.static_scope.map_or("unsupported", Scope::as_str),
                            dep.scopes
                                .dynamic_scope
                                .map_or("unsupported", Scope::as_str)
                        ))
                    });
                let scope_of = dep
                    .scopes
                    .static_scope
                    .or(dep.scopes.dynamic_scope)
                    .unwrap_or(s);
                return Some(SkipReason::Subscope(scope_of, Box::new(inner)));
            }
            return Some(SkipReason::Dependency {
                rule: dep.name.clone(),
                scope: s,
            });
        }
    }
    None
}

struct Compiler<'c> {
    predicates: &'c mut Vec<Predicate>,
    ids: &'c mut HashMap<(bool, String), usize>,
    patterns: &'c mut Vec<String>,
    check: RegexCheck,
}

impl Compiler<'_> {
    fn compile(&mut self, node: &Node) -> Result<Expr, String> {
        Ok(match node {
            Node::And(kids) => Expr::And(self.all(kids)?),
            Node::Or(kids) => Expr::Or(self.all(kids)?),
            Node::Some(n, kids) => Expr::Some(*n, self.all(kids)?),
            Node::Not(kid) => Expr::Not(Box::new(self.compile(kid)?)),
            Node::Range(f, min, max) => Expr::Range(range_key(f), *min, *max),
            Node::Feature(f) => self.feature(f)?,
            // Extracted before compiling; a leftover subscope never matches.
            Node::Subscope(..) => Expr::Or(Vec::new()),
        })
    }

    fn all(&mut self, kids: &[Node]) -> Result<Vec<Expr>, String> {
        kids.iter().map(|k| self.compile(k)).collect()
    }

    fn feature(&mut self, f: &Feature) -> Result<Expr, String> {
        Ok(match f {
            Feature::Substring(s) => Expr::Pred(self.predicate(true, s)?),
            Feature::Regex(s) => Expr::Pred(self.predicate(false, s)?),
            Feature::Bytes(b) => Expr::BytesPrefix(b.clone()),
            Feature::Os(o) => Expr::Os(o.clone()),
            other => Expr::Has(range_key(other)),
        })
    }

    fn predicate(&mut self, substring: bool, source: &str) -> Result<usize, String> {
        if let Some(id) = self.ids.get(&(substring, source.to_owned())) {
            return Ok(*id);
        }
        let (predicate, pattern) = if substring {
            (
                Predicate::Substring(source.to_owned()),
                regex::escape(source),
            )
        } else if self.check == RegexCheck::OnUse {
            let pattern = regex_pattern(source);
            (
                Predicate::Deferred(DeferredRegex::new(pattern.clone())),
                pattern,
            )
        } else {
            let pattern = regex_pattern(source);
            let re = compile_regex(&pattern).map_err(|e| {
                let first = e.to_string();
                let first = first.lines().last().unwrap_or("").trim().to_owned();
                format!("{source}: {first}")
            })?;
            (Predicate::Regex(re), pattern)
        };
        let id = self.predicates.len();
        self.predicates.push(predicate);
        self.patterns.push(pattern);
        self.ids.insert((substring, source.to_owned()), id);
        Ok(id)
    }
}

/// The Rust pattern of a capa regex `/…/` or `/…/i` (`DOTALL` is set on the builder).
#[must_use]
pub fn regex_pattern(source: &str) -> String {
    let insensitive = source.ends_with("/i");
    let end = source.len().saturating_sub(if insensitive { 2 } else { 1 });
    let body = source.get(1..end).unwrap_or("");
    if insensitive {
        format!("(?i){body}")
    } else {
        body.to_owned()
    }
}

/// The feature-set key a feature (or a `count` child) is looked up with.
fn range_key(f: &Feature) -> Key {
    match f {
        Feature::Api(s) => Key::Api(s.clone()),
        Feature::String(s) => Key::String(s.clone()),
        Feature::Bytes(b) => Key::Bytes(b.clone()),
        Feature::Number(n) => Key::Number(*n),
        Feature::Section(s) => Key::Section(s.clone()),
        Feature::Import(s) => Key::Import(s.clone()),
        Feature::Export(s) => Key::Export(s.clone()),
        Feature::Os(s) => Key::Os(s.clone()),
        Feature::Arch(s) => Key::Arch(s.clone()),
        Feature::Format(s) => Key::Format(s.clone()),
        Feature::Match(s) => Key::Match(s.clone()),
        other => Key::Never(other.kind()),
    }
}

/// One match: a rule and the scopes where it matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMatch {
    /// Rule index.
    pub rule: usize,
    /// Scopes, in [`MATCHED_SCOPES`] order.
    pub scopes: Vec<Scope>,
}

/// Matching stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped {
    /// The work limit.
    Work,
    /// The caller's deadline.
    Deadline,
}

/// The call features of one trace entry.
fn call_features(name: &str, globals: &[Key], loc: Loc) -> FeatureSet {
    let mut set = FeatureSet::new();
    let bare = name.rsplit('!').next().unwrap_or(name);
    set.insert(Key::Api(bare.to_owned()), loc);
    // capa `generate_symbols`: also without the A/W suffix.
    if bare.len() >= 2
        && (bare.ends_with('A') || bare.ends_with('W'))
        && let Some(stem) = bare.get(..bare.len().saturating_sub(1))
    {
        set.insert(Key::Api(stem.to_owned()), loc);
    }
    for g in globals {
        set.insert(g.clone(), Loc::NoAddress);
    }
    set
}

impl Inner {
    fn index_match(&self, set: &mut FeatureSet, rule: usize, loc: Loc) {
        let Some(r) = self.rules.get(rule) else {
            return;
        };
        set.insert(Key::Match(r.name.clone()), loc);
        let mut ns = r.namespace.clone();
        while let Some(n) = ns.filter(|n| !n.is_empty()) {
            ns = n.rsplit_once('/').map(|(head, _)| head.to_owned());
            set.insert(Key::Match(n), loc);
        }
    }

    /// Evaluates the rules of scope slot `s` in order against `set`, indexing each match into
    /// it; returns the matched rules.
    fn match_scope(
        &self,
        s: usize,
        set: &mut FeatureSet,
        loc: Loc,
        ev: &mut Evaluator<'_>,
    ) -> Result<Vec<usize>, Exhausted> {
        let mut matched = Vec::new();
        for &i in self.order.get(s).map_or(&[][..], Vec::as_slice) {
            let Some(e) = self.rules.get(i).and_then(|r| r.expr.as_ref()) else {
                continue;
            };
            if ev.eval(e, set)? {
                self.index_match(set, i, loc);
                matched.push(i);
            }
        }
        Ok(matched)
    }

    /// Matches the call and span-of-calls rules over `trace` (capa `find_thread_capabilities`
    /// for the one emulated thread) and then the file rules over `file` plus every lower match
    /// (capa `find_file_capabilities`). `keep_going` is asked between calls.
    pub fn run(
        &self,
        mut file: FeatureSet,
        globals: &[Key],
        trace: &[String],
        max_work: u64,
        keep_going: &mut dyn FnMut() -> bool,
    ) -> (Vec<RawMatch>, Option<Stopped>) {
        let mut ev = Evaluator::new(&self.predicates, max_work);
        let mut hits: BTreeMap<usize, [bool; 3]> = BTreeMap::new();
        let mut lower: Vec<(usize, Loc)> = Vec::new();
        let mut stopped = None;
        let mut window: VecDeque<FeatureSet> = VecDeque::with_capacity(SPAN_SIZE);
        let mut last_span: HashSet<usize> = HashSet::new();
        for (n, name) in trace.iter().enumerate() {
            if n % 64 == 0 && !keep_going() {
                stopped = Some(Stopped::Deadline);
                break;
            }
            let loc = Loc::Call(u32::try_from(n).unwrap_or(u32::MAX));
            let mut call = call_features(name, globals, loc);
            let Ok(matched) = self.match_scope(1, &mut call, loc, &mut ev) else {
                stopped = Some(Stopped::Work);
                break;
            };
            for i in matched {
                hits.entry(i).or_default()[1] = true;
                lower.push((i, loc));
            }
            if window.len() == SPAN_SIZE {
                window.pop_front();
            }
            window.push_back(call);
            let mut span = FeatureSet::new();
            for c in &window {
                span.merge(c);
            }
            let Ok(matched) = self.match_scope(2, &mut span, loc, &mut ev) else {
                stopped = Some(Stopped::Work);
                break;
            };
            // capa `SpanOfCallsMatcher`: a rule matched in the immediately preceding span is
            // not reported again, unless a newly matched rule depends on it.
            let now: HashSet<usize> = matched.iter().copied().collect();
            let mut suppressed: HashSet<usize> = last_span.clone();
            for new in now.difference(&last_span) {
                if let Some(r) = self.rules.get(*new) {
                    for d in &r.deps {
                        suppressed.remove(d);
                    }
                }
            }
            for i in matched {
                if suppressed.contains(&i) {
                    continue;
                }
                hits.entry(i).or_default()[2] = true;
                lower.push((i, loc));
            }
            last_span = now;
        }
        if stopped.is_none() && !keep_going() {
            stopped = Some(Stopped::Deadline);
        }
        if stopped.is_none() {
            for (i, loc) in &lower {
                self.index_match(&mut file, *i, *loc);
            }
            match self.match_scope(0, &mut file, Loc::NoAddress, &mut ev) {
                Ok(matched) => {
                    for i in matched {
                        hits.entry(i).or_default()[0] = true;
                    }
                }
                Err(Exhausted) => stopped = Some(Stopped::Work),
            }
        }
        let matches = hits
            .into_iter()
            .map(|(rule, at)| RawMatch {
                rule,
                scopes: MATCHED_SCOPES
                    .iter()
                    .zip(at)
                    .filter_map(|(s, hit)| hit.then_some(*s))
                    .collect(),
            })
            .collect();
        (matches, stopped)
    }
}
