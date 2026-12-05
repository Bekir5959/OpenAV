// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Unit tests of the capability matcher: load report, exactness, scopes and capa semantics
//! (Phase 6.5 WP D acceptance, docs/PHASE6_5_PLAN.md "WP D refresh").

use std::collections::BTreeMap;

use super::*;

/// A rule file: `features` is the YAML block below `features:` (indented by four spaces).
fn src(
    name: &str,
    ns: Option<&str>,
    scopes: (&str, &str),
    extra: &str,
    features: &str,
) -> (String, String) {
    let ns = ns
        .map(|n| format!("    namespace: {n}\n"))
        .unwrap_or_default();
    let text = format!(
        "rule:\n  meta:\n    name: {name}\n{ns}    authors:\n      - test@example.invalid\n    scopes:\n      static: {}\n      dynamic: {}\n{extra}  features:\n{features}",
        scopes.0, scopes.1
    );
    (format!("{}.yml", name.replace(' ', "-")), text)
}

const FILE: (&str, &str) = ("file", "file");
const CALL: (&str, &str) = ("function", "call");
const SPAN: (&str, &str) = ("function", "span of calls");

fn facts() -> FileFacts {
    let mut imports = Vec::new();
    for name in [
        "kernel32.CreateFileA",
        "CreateFileA",
        "kernel32.CreateFile",
        "CreateFile",
    ] {
        imports.push((name.to_owned(), 0x1_4000_2000));
    }
    imports.push(("ws2_32.#1".to_owned(), 0x1_4000_2008));
    FileFacts {
        imports,
        exports: vec![("InstallService".to_owned(), 0x1_4000_1000)],
        sections: vec![
            (".text".to_owned(), 0x1_4000_1000),
            ("UPX0".to_owned(), 0x1_4000_3000),
        ],
        arch: Some("amd64".to_owned()),
    }
}

const STRINGS: &[u8] = b"\x00hello world\x00\x01Software\\Run\x00\x01dup!\x02dup!\x00";

fn matched(rules: &CapaRules, trace: &[&str]) -> BTreeMap<String, Vec<Scope>> {
    let trace: Vec<String> = trace.iter().map(|s| (*s).to_owned()).collect();
    let out = rules.match_facts(
        &facts(),
        STRINGS,
        &trace,
        &CapaLimits::default(),
        &mut || true,
    );
    assert_eq!(out.incomplete, None);
    out.matches
        .into_iter()
        .map(|m| (m.name, m.scopes))
        .collect()
}

fn names(rules: &CapaRules, trace: &[&str]) -> Vec<String> {
    matched(rules, trace).into_keys().collect()
}

fn set(sources: Vec<(String, String)>) -> CapaRules {
    CapaRules::from_sources(sources)
}

fn reason(rules: &CapaRules, name: &str) -> SkipReason {
    rules
        .report()
        .skipped
        .iter()
        .find(|s| s.name.as_deref() == Some(name))
        .map(|s| s.reason.clone())
        .unwrap_or_else(|| panic!("{name} is not skipped: {:#?}", rules.report()))
}

/// Positive and negative case of every file-scope feature kind.
#[test]
fn file_scope_features() {
    let cases: &[(&str, &str, bool)] = &[
        ("import a/w", "    - import: kernel32.CreateFile", true),
        ("import plain", "    - import: CreateFileA", true),
        ("import ordinal", "    - import: ws2_32.#1", true),
        ("import missing", "    - import: WriteFile", false),
        ("export yes", "    - export: InstallService", true),
        ("export no", "    - export: ServiceMain", false),
        ("section yes", "    - section: UPX0", true),
        ("section no", "    - section: .petite", false),
        ("string exact", "    - string: \"hello world\"", true),
        (
            "string is not a substring",
            "    - string: \"hello\"",
            false,
        ),
        ("string escapes", "    - string: \"Software\\\\Run\"", true),
        ("regex yes", "    - string: /HELLO W/i", true),
        ("regex case", "    - string: /HELLO W/", false),
        ("regex anchored no", "    - string: /^world/", false),
        ("substring yes", "    - substring: \"lo wo\"", true),
        ("substring no", "    - substring: \"xyz\"", false),
        ("os yes", "    - os: windows", true),
        ("os any", "    - os: any", true),
        ("os no", "    - os: linux", false),
        ("arch yes", "    - arch: amd64", true),
        ("arch no", "    - arch: i386", false),
        ("format yes", "    - format: pe", true),
        ("format no", "    - format: elf", false),
    ];
    let rules = set(cases
        .iter()
        .map(|(n, f, _)| src(n, Some("test/file"), FILE, "", f))
        .collect());
    assert_eq!(rules.report().skipped, vec![]);
    assert_eq!(rules.report().file_scope, cases.len());
    let got = names(&rules, &[]);
    for (name, _, want) in cases {
        assert_eq!(got.contains(&(*name).to_owned()), *want, "{name}");
    }
}

/// Positive and negative case of every statement, with descriptions.
#[test]
fn statements() {
    let cases: &[(&str, &str, bool)] = &[
        (
            "and yes",
            "    - and:\n      - description: both\n      - section: UPX0\n      - os: windows",
            true,
        ),
        (
            "and no",
            "    - and:\n      - section: UPX0\n      - os: linux",
            false,
        ),
        (
            "or yes",
            "    - or:\n      - section: nope\n      - export: InstallService",
            true,
        ),
        (
            "or no",
            "    - or:\n      - section: nope\n      - export: nope",
            false,
        ),
        ("not yes", "    - not:\n      - section: nope", true),
        ("not no", "    - not:\n      - section: UPX0", false),
        (
            "some yes",
            "    - 2 or more:\n      - section: UPX0\n      - section: nope\n      - os: windows",
            true,
        ),
        (
            "some no",
            "    - 2 or more:\n      - section: UPX0\n      - section: nope",
            false,
        ),
        // Duplicate feature children are removed before counting (capa `unique`).
        (
            "some dedup",
            "    - 2 or more:\n      - section: UPX0\n      - section: UPX0",
            false,
        ),
        (
            "optional",
            "    - and:\n      - section: UPX0\n      - optional:\n        - section: nope",
            true,
        ),
        ("count yes", "    - count(string(dup!)): 2", true),
        ("count no", "    - count(string(dup!)): 3 or more", false),
        (
            "count fewer",
            "    - count(section(UPX0)): 1 or fewer",
            true,
        ),
        (
            "count range",
            "    - count(import(CreateFile)): (1, 3)",
            true,
        ),
        ("count zero", "    - count(export(nope)): 0", true),
        // capa: `count(string(/re/))` never counts anything.
        (
            "count regex",
            "    - count(string(/dup/)): 1 or more",
            false,
        ),
        (
            "description",
            "    - section: UPX0\n      description: packer section",
            true,
        ),
    ];
    let rules = set(cases
        .iter()
        .map(|(n, f, _)| src(n, None, FILE, "", f))
        .collect());
    assert_eq!(rules.report().skipped, vec![]);
    let got = names(&rules, &[]);
    for (name, _, want) in cases {
        assert_eq!(got.contains(&(*name).to_owned()), *want, "{name}");
    }
}

/// `api` at call scope: the DLL part is ignored on both sides, `A`/`W` are optional, and a
/// single call matches a `call` rule while a `span of calls` rule may combine calls.
#[test]
fn api_at_call_and_span_scope() {
    let rules = set(vec![
        src(
            "api dll",
            None,
            CALL,
            "",
            "    - api: kernel32.VirtualAlloc",
        ),
        src("api aw", None, CALL, "", "    - api: MessageBox"),
        src("api exact w", None, CALL, "", "    - api: MessageBoxW"),
        src("api exact a", None, CALL, "", "    - api: MessageBoxA"),
        src("api no", None, CALL, "", "    - api: VirtualProtect"),
        src(
            "call and",
            None,
            CALL,
            "",
            "    - and:\n      - api: VirtualAlloc\n      - api: MessageBox",
        ),
        src(
            "span and",
            None,
            SPAN,
            "",
            "    - and:\n      - api: VirtualAlloc\n      - api: MessageBox",
        ),
    ]);
    assert_eq!(rules.report().skipped, vec![]);
    let got = names(&rules, &["kernel32!VirtualAlloc", "user32!MessageBoxW"]);
    assert_eq!(got, vec!["api aw", "api dll", "api exact w", "span and"]);
    // Without a trace nothing dynamic matches.
    assert!(names(&rules, &[]).is_empty());
}

/// Span of calls: the 20 calls up to each call, unordered.
#[test]
fn span_window_is_twenty_calls_unordered() {
    let rules = set(vec![src(
        "a and b",
        None,
        SPAN,
        "",
        "    - and:\n      - api: A\n      - api: B",
    )]);
    let trace = |gap: usize, first: &str, second: &str| {
        let mut t = vec![first.to_owned()];
        t.extend(std::iter::repeat_n("Filler".to_owned(), gap));
        t.push(second.to_owned());
        t
    };
    let hit = |t: Vec<String>| {
        let out = rules.match_facts(&facts(), b"", &t, &CapaLimits::default(), &mut || true);
        !out.matches.is_empty()
    };
    assert!(hit(trace(18, "A", "B")), "20 calls");
    assert!(!hit(trace(19, "A", "B")), "21 calls");
    assert!(hit(trace(0, "B", "A")), "unordered");
    assert!(hit(trace(18, "B", "A")));
}

/// A span match that repeats in overlapping windows is recorded once; a later, separate
/// occurrence is recorded again (capa `SpanOfCallsMatcher`), which `count(match(…))` sees.
#[test]
fn overlapping_spans_are_reported_once() {
    let rules = set(vec![
        src(
            "pair",
            None,
            ("unsupported", "span of calls"),
            "    lib: true\n",
            "    - and:\n      - api: A\n      - api: B",
        ),
        src("once", None, FILE, "", "    - count(match(pair)): 1"),
        src("twice", None, FILE, "", "    - count(match(pair)): 2"),
    ]);
    let mut t = vec!["A", "B", "B", "B"];
    assert_eq!(names(&rules, &t), vec!["once"]);
    t.extend(std::iter::repeat_n("Filler", 25));
    t.extend(["A", "B"]);
    assert_eq!(names(&rules, &t), vec!["twice"]);
}

/// `match` over rule names and namespaces, `lib` rules evaluated but never reported, matches
/// flowing from call to span to file scope, and namespaces taking precedence over names.
#[test]
fn match_names_namespaces_and_lib_rules() {
    let rules = set(vec![
        src(
            "alloc",
            Some("lib/memory"),
            CALL,
            "    lib: true\n",
            "    - api: VirtualAlloc",
        ),
        src(
            "write",
            Some("host/memory/write"),
            ("unsupported", "call"),
            "",
            "    - api: WriteProcessMemory",
        ),
        src(
            "inject",
            Some("host/inject"),
            ("unsupported", "span of calls"),
            "",
            "    - and:\n      - match: alloc\n      - match: host/memory",
        ),
        src(
            "file level",
            None,
            FILE,
            "",
            "    - and:\n      - match: inject\n      - match: host",
        ),
        // A rule named like a namespace: the namespace wins (capa `get_dependencies`).
        src("host/memory", None, FILE, "", "    - section: nope"),
        src("by namespace", None, FILE, "", "    - match: host/memory"),
    ]);
    assert_eq!(rules.report().skipped, vec![]);
    let got = matched(
        &rules,
        &["kernel32!VirtualAlloc", "kernel32!WriteProcessMemory"],
    );
    let keys: Vec<&str> = got.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["by namespace", "file level", "inject", "write"]);
    assert_eq!(got["inject"], vec![Scope::SpanOfCalls]);
    assert_eq!(got["write"], vec![Scope::Call]);
    // Without the trace, nothing that depends on calls matches.
    assert!(names(&rules, &[]).is_empty());
}

/// Rules that are not matched are listed with their first reason.
#[test]
fn skipped_rules_are_listed() {
    let rules = set(vec![
        src(
            "mnem",
            None,
            ("function", "unsupported"),
            "",
            "    - mnemonic: xor",
        ),
        src(
            "fn only",
            None,
            ("function", "unsupported"),
            "",
            "    - api: CreateFile",
        ),
        src(
            "arg number",
            None,
            ("function", "call"),
            "",
            "    - and:\n      - api: VirtualAlloc\n      - number: 0x40",
        ),
        src(
            "arg in call",
            None,
            ("function", "span of calls"),
            "",
            "    - or:\n      - call:\n        - and:\n          - api: VirtualAlloc\n          - number: 0x40",
        ),
        src("needs fn", None, FILE, "", "    - match: fn only"),
        src("missing", None, FILE, "", "    - match: nowhere"),
        src("cycle a", None, FILE, "", "    - match: cycle b"),
        src("cycle b", None, FILE, "", "    - match: cycle a"),
        src("bad regex", None, FILE, "", "    - string: /a{2,1}/"),
        ("broken.yml".to_owned(), "rule: [".to_owned()),
        (
            "invalid.yml".to_owned(),
            src("invalid", None, FILE, "", "    - number: 5").1,
        ),
        (
            "zz-dup.yml".to_owned(),
            src("mnem", None, FILE, "", "    - section: x").1,
        ),
        // A basic-block subscope does not matter at span scope: the rule is still matched there.
        src(
            "bb sub",
            None,
            SPAN,
            "",
            "    - or:\n      - api: A\n      - basic block:\n        - mnemonic: xor",
        ),
    ]);
    assert_eq!(
        reason(&rules, "mnem"),
        SkipReason::Feature("mnemonic".into())
    );
    assert_eq!(
        reason(&rules, "fn only"),
        SkipReason::Scope("function/unsupported".into())
    );
    assert_eq!(
        reason(&rules, "arg number"),
        SkipReason::CallArguments("number".into())
    );
    assert_eq!(
        reason(&rules, "arg in call"),
        SkipReason::Subscope(
            Scope::Call,
            Box::new(SkipReason::CallArguments("number".into()))
        )
    );
    assert_eq!(
        reason(&rules, "needs fn"),
        SkipReason::Dependency {
            rule: "fn only".into(),
            scope: Scope::Function
        }
    );
    assert_eq!(
        reason(&rules, "missing"),
        SkipReason::MissingDependency("nowhere".into())
    );
    assert_eq!(reason(&rules, "cycle a"), SkipReason::Cycle);
    assert_eq!(reason(&rules, "cycle b"), SkipReason::Cycle);
    assert!(matches!(reason(&rules, "bad regex"), SkipReason::Regex(_)));
    assert_eq!(
        reason(&rules, "mnem"),
        SkipReason::Feature("mnemonic".into())
    );
    let by_path: BTreeMap<&str, &SkipReason> = rules
        .report()
        .skipped
        .iter()
        .map(|s| (s.path.as_str(), &s.reason))
        .collect();
    assert!(matches!(by_path["broken.yml"], SkipReason::Invalid(_)));
    assert!(
        matches!(by_path["invalid.yml"], SkipReason::Invalid(w) if w.contains("not supported for scopes"))
    );
    assert_eq!(by_path["zz-dup.yml"], &SkipReason::Duplicate);
    assert_eq!(
        rules.matched_scopes("bb sub"),
        Some(vec![Scope::SpanOfCalls])
    );
    assert_eq!(rules.report().files, 13);
    assert_eq!(rules.report().supported, 1);
    assert_eq!(rules.report().skipped.len(), 12);
}

/// The work limit and the deadline make the result incomplete, never silently complete.
#[test]
fn limits_make_the_result_incomplete() {
    let rules = set(vec![
        src("s", None, FILE, "", "    - string: \"hello world\""),
        src("a", None, CALL, "", "    - api: A"),
    ]);
    let tight = CapaLimits {
        max_work: 1,
        ..CapaLimits::default()
    };
    let out = rules.match_facts(
        &facts(),
        STRINGS,
        &["A".into(), "A".into()],
        &tight,
        &mut || true,
    );
    assert!(out.incomplete.unwrap().contains("rule evaluations"));
    let few = CapaLimits {
        max_strings: 1,
        ..CapaLimits::default()
    };
    let out = rules.match_facts(&facts(), STRINGS, &[], &few, &mut || true);
    assert!(out.incomplete.unwrap().contains("first 1 strings"));
    let out = rules.match_facts(&facts(), STRINGS, &[], &CapaLimits::default(), &mut || {
        false
    });
    assert!(out.incomplete.unwrap().contains("deadline"));
    assert!(out.matches.is_empty());
}

/// Signals: `Info`, source `Capability`, 0 points, ATT&CK IDs from the rule, metadata in the
/// reason.
#[test]
fn signals_carry_the_rule_metadata() {
    let rules = set(vec![src(
        "packed with test packer",
        Some("anti-analysis/packer/test"),
        FILE,
        "    att&ck:\n      - Defense Evasion::Obfuscated Files or Information::Software Packing [T1027.002]\n    mbc:\n      - Anti-Static Analysis::Software Packing [F0001]\n",
        "    - section: UPX0",
    )]);
    let out = rules.match_facts(&facts(), b"", &[], &CapaLimits::default(), &mut || true);
    let [s] = out.signals.as_slice() else {
        panic!("{out:?}")
    };
    assert_eq!(s.id, "CAPA-PACKED-WITH-TEST-PACKER");
    assert_eq!(
        (s.source, s.direction, s.score),
        (SignalSource::Capability, av_core::Direction::Info, 0)
    );
    assert_eq!(s.attack, vec!["T1027.002"]);
    for part in [
        "anti-analysis/packer/test",
        "file scope",
        "T1027.002",
        "F0001",
        "test@example.invalid",
        "packed-with-test-packer.yml",
    ] {
        assert!(s.reason.contains(part), "{part}: {}", s.reason);
    }
    assert_eq!(
        CapaRules::signal_id("  create TCP socket (x86) "),
        "CAPA-CREATE-TCP-SOCKET-X86"
    );
}

/// The vendored capa-rules at the pinned commit: what is matched and what is skipped, by
/// reason. An upstream update or a matcher change shows up here as a diff (D-114).
#[test]
fn bundled_rule_counts_are_pinned() {
    let rules = CapaRules::bundled();
    let r = rules.report();
    assert_eq!(
        (
            r.files,
            r.supported,
            r.file_scope,
            r.call_scope,
            r.span_scope
        ),
        (663, 273, 118, 80, 75)
    );
    let expected: BTreeMap<String, usize> = [
        ("call argument bytes", 3),
        ("call argument number", 79),
        ("call argument string", 59),
        ("call argument string (regex)", 30),
        ("call argument substring", 38),
        ("dependency", 25),
        ("feature basic blocks", 2),
        ("feature characteristic: call $+5", 1),
        ("feature characteristic: calls from", 1),
        ("feature characteristic: embedded pe", 1),
        ("feature characteristic: forwarded export", 1),
        ("feature characteristic: indirect call", 4),
        ("feature characteristic: loop", 9),
        ("feature characteristic: nzxor", 8),
        ("feature characteristic: peb access", 2),
        ("feature characteristic: recursive call", 1),
        ("feature characteristic: stack string", 1),
        ("feature characteristic: tight loop", 2),
        ("feature class", 7),
        ("feature com/class", 1),
        ("feature function-name", 1),
        ("feature mnemonic", 21),
        ("feature namespace", 1),
        ("feature offset", 22),
        ("feature operand number", 8),
        ("feature operand offset", 1),
        ("feature property", 20),
        ("missing dependency", 5),
        ("scope basic block/unsupported", 12),
        ("scope function/unsupported", 23),
        ("scope instruction/unsupported", 1),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(r.skipped_by_category(), expected);
    assert_eq!(r.supported + r.skipped.len(), r.files);
    // Every reportable rule has its own signal ID.
    let mut ids = std::collections::BTreeSet::new();
    for rule in rules.inner.rules.iter().filter(|r| r.reportable) {
        assert!(
            ids.insert(CapaRules::signal_id(&rule.name)),
            "{}",
            rule.name
        );
    }
    // Rules everyone knows: matched where expected.
    assert_eq!(
        rules.matched_scopes("packed with UPX"),
        Some(vec![Scope::File])
    );
    assert_eq!(
        rules.matched_scopes("create or open mutex on Windows"),
        Some(vec![Scope::Call])
    );
}

/// The bundled set on facts of a UPX-packed image: the packer rule matches, `internal/` and
/// `lib` rules are never reported.
#[test]
fn bundled_rules_match_upx_sections() {
    let rules = CapaRules::bundled();
    let facts = FileFacts {
        sections: vec![("UPX0".into(), 0x1000), ("UPX1".into(), 0x2000)],
        arch: Some("i386".into()),
        ..FileFacts::default()
    };
    let out = rules.match_facts(
        &facts,
        b"",
        &["kernel32!CreateMutexA".into()],
        &CapaLimits::default(),
        &mut || true,
    );
    let names: Vec<&str> = out.matches.iter().map(|m| m.name.as_str()).collect();
    assert!(names.contains(&"packed with UPX"), "{names:?}");
    assert!(
        names.contains(&"create or open mutex on Windows"),
        "{names:?}"
    );
    assert!(
        out.matches
            .iter()
            .all(|m| !m.namespace.as_deref().unwrap_or("").starts_with("internal")),
        "{names:?}"
    );
}

/// D-241: the vendored rules compile their regexes together and one by one only on first use.
/// That is only the same rule set as loading them like any other rule files if every one of
/// their patterns compiles on its own within the size limit; this test is that check, and it
/// pins that the bundled set really defers (the per-pattern compilation is the largest part of
/// the allocations of loading the rules).
#[test]
fn bundled_rules_load_the_same_with_every_regex_checked_at_load() {
    let bundled = CapaRules::bundled();
    let checked = CapaRules::from_sources(CapaRules::bundled_sources());
    assert_eq!(bundled.fingerprint(), checked.fingerprint());
    let (a, b) = (&bundled.inner, &checked.inner);
    assert_eq!(a.report, b.report);
    assert_eq!(a.order, b.order);
    assert_eq!(a.wanted_strings, b.wanted_strings);
    assert_eq!(a.rules.len(), b.rules.len());
    for (x, y) in a.rules.iter().zip(&b.rules) {
        assert_eq!(
            (&x.name, &x.path, x.parent, &x.deps, x.exact, x.reportable),
            (&y.name, &y.path, y.parent, &y.deps, y.exact, y.reportable)
        );
        assert_eq!(
            format!("{:?}", x.expr),
            format!("{:?}", y.expr),
            "{}",
            x.name
        );
    }
    assert!(a.predicate_set.is_some() && b.predicate_set.is_some());
    assert_eq!(
        a.predicate_set.as_ref().map(regex::RegexSet::patterns),
        b.predicate_set.as_ref().map(regex::RegexSet::patterns)
    );
    assert_eq!(a.predicates.len(), b.predicates.len());
    let mut deferred = 0usize;
    for (x, y) in a.predicates.iter().zip(&b.predicates) {
        match (x, y) {
            (matcher::Predicate::Substring(x), matcher::Predicate::Substring(y)) => {
                assert_eq!(x, y);
            }
            (matcher::Predicate::Deferred(x), matcher::Predicate::Regex(y)) => {
                // The pattern compiles on its own, to the regex the checked load compiled.
                let x = x.regex().expect("a bundled pattern compiles on its own");
                assert_eq!(x.as_str(), y.as_str());
                deferred += 1;
            }
            other => panic!("predicate kinds differ: {other:?}"),
        }
    }
    assert!(deferred > 400, "{deferred} regexes of the bundled rules");
    assert!(
        b.report
            .skipped
            .iter()
            .all(|s| !matches!(s.reason, SkipReason::Regex(_)))
    );
}

/// D-241: a set that cannot defer (one pattern does not compile) is loaded exactly like rule
/// files from outside: the broken pattern is the reported issue of its rule and the other
/// regexes are compiled while loading.
#[test]
fn a_bundled_set_with_a_broken_regex_is_checked_at_load() {
    let sources = || {
        vec![
            src("bad regex", None, FILE, "", "    - string: /a{2,1}/"),
            src("good regex", None, FILE, "", "    - string: /hel+o/i"),
        ]
    };
    let bundled = CapaRules::load(sources(), ruleset::build_bundled);
    let checked = set(sources());
    assert_eq!(bundled.report(), checked.report());
    assert!(matches!(
        reason(&bundled, "bad regex"),
        SkipReason::Regex(_)
    ));
    assert!(
        bundled
            .inner
            .predicates
            .iter()
            .all(|p| matches!(p, matcher::Predicate::Regex(_))),
        "{:?}",
        bundled.inner.predicates
    );
    assert_eq!(matched(&bundled, &[]), matched(&checked, &[]));
    assert!(matched(&bundled, &[]).contains_key("good regex"));
}

/// D-241: deferred regexes match like regexes compiled while loading, through the combined set
/// (the file scope's string pass) and when a predicate is tested on its own.
#[test]
fn deferred_regexes_match_like_checked_ones() {
    let sources = || {
        vec![
            src("re", None, FILE, "", "    - string: /^HEL+O.WORLD$/i"),
            src("other", None, FILE, "", "    - string: /^goodbye/"),
            src("sub", None, FILE, "", "    - substring: \"ware\\\\Run\""),
        ]
    };
    let bundled = CapaRules::load(sources(), ruleset::build_bundled);
    let checked = set(sources());
    assert_eq!(bundled.report(), checked.report());
    assert_eq!(bundled.report().skipped, vec![]);
    let deferred: Vec<&matcher::Predicate> = bundled
        .inner
        .predicates
        .iter()
        .filter(|p| matches!(p, matcher::Predicate::Deferred(_)))
        .collect();
    assert_eq!(deferred.len(), 2, "{:?}", bundled.inner.predicates);
    let found = matched(&bundled, &[]);
    assert_eq!(found, matched(&checked, &[]));
    assert_eq!(
        found.keys().map(String::as_str).collect::<Vec<_>>(),
        ["re", "sub"]
    );
    // On their own (what the evaluator does for a feature set without the bulk results).
    for (x, y) in bundled
        .inner
        .predicates
        .iter()
        .zip(&checked.inner.predicates)
    {
        for s in ["hello world", "HELLLO\nWORLD", "goodbye", "say goodbye", ""] {
            assert_eq!(x.test(s), y.test(s), "{x:?} on {s:?}");
        }
    }
    assert!(deferred.iter().any(|p| p.test("hello world")));
}

/// D-447: the bundle is masked in the program and unmasked to exactly the rule files on disk.
#[test]
fn bundled_sources_are_the_rule_files() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/capa");
    let sources = CapaRules::bundled_sources();
    assert!(sources.len() > 100, "{} bundled rule files", sources.len());
    for (rel, text) in &sources {
        let on_disk = std::fs::read_to_string(root.join(rel)).unwrap();
        assert_eq!(text, &on_disk, "{rel}");
    }
    for (rel, masked) in bundle::BUNDLED {
        let on_disk = std::fs::read(root.join(rel)).unwrap();
        assert_ne!(*masked, on_disk.as_slice(), "{rel} is masked");
    }
}
