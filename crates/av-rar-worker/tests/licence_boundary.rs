// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Licence boundary of the RAR worker (docs/RAR_WORKER_PLAN.md "Dependency rules", D-63, D-70,
//! D-80).
//!
//! `av-rar-worker`, `av-rar-proto` and the emulation protocol `av-emu-proto` (D-102) must never
//! depend — normally, as build dependency or as
//! dev-dependency — on `av-core`, `av-scan` or any other first-party (AGPL) crate, and every
//! package in their resolved graph must offer a permissive licence. The licence field is
//! evaluated as an SPDX expression, not searched for "GPL": `OR` offers a choice (one permissive
//! alternative is enough), `AND` requires every part, `A WITH E` is judged as a whole, and an
//! unknown or unparsable expression fails. The only package allowed to build native code is
//! `unrar_sys`.
//!
//! Two views of the graph are checked: `cargo metadata` (all targets, the roots' dev-dependencies
//! included) and `cargo tree -e normal,build --target all` (what the CI step prints).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// The permissive licences of the root `deny.toml` allow list (kept in sync by hand; the
/// GPL family can never appear here, see `the_allow_list_is_permissive`).
const PERMISSIVE: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "0BSD",
    "CC0-1.0",
    "MPL-2.0",
    "bzip2-1.0.6",
];

/// The crates on the permissive side of the boundary.
const ROOTS: [&str; 3] = ["av-rar-worker", "av-rar-proto", "av-emu-proto"];

/// Build-time tools that compile native code.
const NATIVE_BUILD_TOOLS: [&str; 4] = ["cc", "cmake", "bindgen", "pkg-config"];

// ---------------------------------------------------------------------------------------------
// SPDX expressions
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
enum Expr {
    License(String),
    With(String, String),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    for c in text.chars() {
        match c {
            '(' | ')' | '/' => {
                if !word.is_empty() {
                    tokens.push(std::mem::take(&mut word));
                }
                // `MIT/Apache-2.0` is the legacy crates.io spelling of `MIT OR Apache-2.0`.
                tokens.push(if c == '/' {
                    "OR".to_owned()
                } else {
                    c.to_string()
                });
            }
            c if c.is_whitespace() => {
                if !word.is_empty() {
                    tokens.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

struct Parser {
    tokens: Vec<String>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn bump(&mut self) -> Option<String> {
        let t = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn is_op(&self, op: &str) -> bool {
        self.peek().is_some_and(|t| t.eq_ignore_ascii_case(op))
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while self.is_op("OR") {
            self.bump();
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.with()?;
        while self.is_op("AND") {
            self.bump();
            left = Expr::And(Box::new(left), Box::new(self.with()?));
        }
        Ok(left)
    }

    fn with(&mut self) -> Result<Expr, String> {
        let primary = self.primary()?;
        if self.is_op("WITH") {
            self.bump();
            let exception = self.identifier()?;
            return match primary {
                Expr::License(id) => Ok(Expr::With(id, exception)),
                _ => Err("WITH after a parenthesized expression".to_owned()),
            };
        }
        Ok(primary)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        if self.peek() == Some("(") {
            self.bump();
            let inner = self.or()?;
            if self.bump().as_deref() != Some(")") {
                return Err("missing ')'".to_owned());
            }
            return Ok(inner);
        }
        Ok(Expr::License(self.identifier()?))
    }

    fn identifier(&mut self) -> Result<String, String> {
        match self.bump() {
            Some(t)
                if !["(", ")"].contains(&t.as_str())
                    && !["AND", "OR", "WITH"]
                        .iter()
                        .any(|op| t.eq_ignore_ascii_case(op)) =>
            {
                Ok(t)
            }
            other => Err(format!("expected a licence identifier, found {other:?}")),
        }
    }
}

fn parse(text: &str) -> Result<Expr, String> {
    let mut parser = Parser {
        tokens: tokenize(text),
        pos: 0,
    };
    if parser.tokens.is_empty() {
        return Err("empty expression".to_owned());
    }
    let expr = parser.or()?;
    if parser.pos != parser.tokens.len() {
        return Err(format!("unexpected trailing tokens in {text:?}"));
    }
    Ok(expr)
}

fn permissive_id(id: &str) -> bool {
    // `X+` means "X or any later version": permissive exactly when X is.
    let id = id.strip_suffix('+').unwrap_or(id);
    PERMISSIVE.contains(&id)
}

fn allows_permissive_choice(expr: &Expr) -> bool {
    match expr {
        Expr::License(id) => permissive_id(id),
        Expr::With(id, exception) => {
            PERMISSIVE.contains(&format!("{id} WITH {exception}").as_str())
        }
        Expr::And(a, b) => allows_permissive_choice(a) && allows_permissive_choice(b),
        Expr::Or(a, b) => allows_permissive_choice(a) || allows_permissive_choice(b),
    }
}

/// `Ok(())` when the SPDX expression `text` offers a choice made only of permissive licences.
fn check_licence(text: &str) -> Result<(), String> {
    let expr = parse(text)?;
    if allows_permissive_choice(&expr) {
        Ok(())
    } else {
        Err(format!("no permissive choice in {text:?}"))
    }
}

#[test]
fn spdx_expressions_are_evaluated_not_searched() {
    for ok in [
        "MIT",
        "MIT OR Apache-2.0",
        "Apache-2.0 OR MIT",
        "MIT/Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
        // r-efi: the LGPL alternative is simply not chosen (D-70).
        "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
        "(MIT OR Apache-2.0) AND Unicode-3.0",
        "Unlicense OR MIT",
        "MIT AND (Apache-2.0 OR GPL-3.0-only)",
        "Apache-2.0+",
    ] {
        assert_eq!(check_licence(ok), Ok(()), "{ok}");
    }
    for bad in [
        "GPL-3.0-only",
        "AGPL-3.0-or-later",
        "LGPL-2.1-or-later",
        "MIT AND GPL-2.0-only",
        "GPL-2.0-only WITH Classpath-exception-2.0",
        "MIT WITH LLVM-exception",
        "(MIT OR Apache-2.0) AND NCSA",
        "LicenseRef-UnRAR",
        "Unknown-License",
        "MIT OR",
        "(MIT",
        "MIT Apache-2.0",
        "",
    ] {
        assert!(check_licence(bad).is_err(), "{bad:?} must fail");
    }
}

#[test]
fn the_allow_list_is_permissive() {
    for id in PERMISSIVE {
        assert!(!id.contains("GPL"), "{id}");
    }
}

// ---------------------------------------------------------------------------------------------
// The graph
// ---------------------------------------------------------------------------------------------

fn workspace_manifest() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml")
}

fn cargo(args: &[&str]) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| env!("CARGO").to_owned());
    let manifest = workspace_manifest();
    let output = Command::new(cargo)
        .args(args)
        .arg("--locked")
        .arg("--manifest-path")
        .arg(&manifest)
        // CI sets CARGO_TERM_COLOR=always; ANSI escapes in `cargo tree` output would be parsed as
        // licence text. Plain output is part of what this test parses.
        .arg("--color")
        .arg("never")
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("run cargo");
    assert!(
        output.status.success(),
        "cargo {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

struct Package {
    name: String,
    version: String,
    license: Option<String>,
}

#[test]
fn metadata_graph_is_permissive_and_free_of_first_party_crates() {
    let meta: Value =
        serde_json::from_str(&cargo(&["metadata", "--format-version", "1"])).expect("JSON");
    let packages: HashMap<String, Package> = meta["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|p| {
            (
                p["id"].as_str().expect("id").to_owned(),
                Package {
                    name: p["name"].as_str().expect("name").to_owned(),
                    version: p["version"].as_str().expect("version").to_owned(),
                    license: p["license"].as_str().map(str::to_owned),
                },
            )
        })
        .collect();
    let members: BTreeSet<&str> = meta["workspace_members"]
        .as_array()
        .expect("workspace_members")
        .iter()
        .map(|m| m.as_str().expect("member id"))
        .collect();
    // id -> [(dependency id, kinds)]
    let mut edges: HashMap<&str, Vec<(&str, Vec<String>)>> = HashMap::new();
    for node in meta["resolve"]["nodes"].as_array().expect("resolve nodes") {
        let id = node["id"].as_str().expect("node id");
        let deps = node["deps"]
            .as_array()
            .expect("deps")
            .iter()
            .map(|d| {
                let kinds = d["dep_kinds"]
                    .as_array()
                    .expect("dep_kinds")
                    .iter()
                    .map(|k| k["kind"].as_str().unwrap_or("normal").to_owned())
                    .collect();
                (d["pkg"].as_str().expect("pkg"), kinds)
            })
            .collect();
        edges.insert(id, deps);
    }

    let roots: Vec<&str> = packages
        .iter()
        .filter(|(id, p)| ROOTS.contains(&p.name.as_str()) && members.contains(id.as_str()))
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(
        roots.len(),
        ROOTS.len(),
        "every permissive crate is a member"
    );
    for root in &roots {
        assert_eq!(
            packages[*root].license.as_deref(),
            Some("MIT OR Apache-2.0"),
            "{} declares its own permissive licence",
            packages[*root].name
        );
    }

    let mut seen: BTreeSet<&str> = roots.iter().copied().collect();
    let mut queue: VecDeque<&str> = roots.iter().copied().collect();
    let mut problems = Vec::new();
    let mut native_builders = BTreeSet::new();
    while let Some(id) = queue.pop_front() {
        let is_root = roots.contains(&id);
        for (dep, kinds) in edges.get(id).map(Vec::as_slice).unwrap_or_default() {
            // The roots' dev-dependencies count too (rule 1); other packages' dev-dependencies
            // are never built for them.
            let followed = kinds.iter().any(|k| is_root || k != "dev");
            if !followed {
                continue;
            }
            let dep_name = packages[*dep].name.as_str();
            if NATIVE_BUILD_TOOLS.contains(&dep_name) && kinds.iter().any(|k| k == "build") {
                native_builders.insert(packages[id].name.clone());
            }
            if seen.insert(dep) {
                queue.push_back(dep);
            }
        }
    }
    for id in &seen {
        let p = &packages[*id];
        if roots.contains(id) {
            continue;
        }
        if members.contains(id) {
            problems.push(format!(
                "{} {} is a first-party (AGPL) crate",
                p.name, p.version
            ));
            continue;
        }
        match p.license.as_deref() {
            None => problems.push(format!("{} {} declares no SPDX licence", p.name, p.version)),
            Some(text) => {
                if let Err(e) = check_licence(text) {
                    problems.push(format!("{} {}: {e}", p.name, p.version));
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "licence boundary violated:\n{}",
        problems.join("\n")
    );
    let names: BTreeSet<&str> = seen.iter().map(|id| packages[*id].name.as_str()).collect();
    assert!(
        names.contains("unrar_sys"),
        "the check is not vacuous: {names:?}"
    );
    for agpl in ["av-core", "av-scan", "av-testkit", "av-sandbox"] {
        assert!(!names.contains(agpl), "{agpl} reached");
    }
    assert_eq!(
        native_builders.into_iter().collect::<Vec<_>>(),
        ["unrar_sys"],
        "only unrar_sys compiles native code"
    );
}

/// The licence part of a `cargo tree --format '{p} {l}'` line: `name vX.Y.Z [(path)] licence [(*)]`.
fn tree_line(line: &str) -> Option<(String, Option<PathBuf>, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('[') {
        return None;
    }
    let line = line.strip_suffix("(*)").unwrap_or(line).trim_end();
    let (name, rest) = line.split_once(' ')?;
    let (_version, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let (path, licence) = match rest.strip_prefix('(') {
        Some(after) => {
            let (path, licence) = after.split_once(')')?;
            (Some(PathBuf::from(path)), licence.trim())
        }
        None => (None, rest.trim()),
    };
    Some((name.to_owned(), path, licence.to_owned()))
}

#[test]
fn cargo_tree_output_is_permissive() {
    let workspace = workspace_manifest()
        .parent()
        .expect("workspace dir")
        .canonicalize()
        .expect("workspace dir");
    let mut problems = Vec::new();
    let mut names = BTreeSet::new();
    for root in ROOTS {
        let out = cargo(&[
            "tree",
            "-p",
            root,
            "-e",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
            "--format",
            "{p} {l}",
        ]);
        for line in out.lines() {
            let Some((name, path, licence)) = tree_line(line) else {
                continue;
            };
            names.insert(name.clone());
            if ROOTS.contains(&name.as_str()) {
                continue;
            }
            if let Some(path) = path
                && path.canonicalize().is_ok_and(|p| p.starts_with(&workspace))
            {
                problems.push(format!("{name} is a first-party (AGPL) crate"));
                continue;
            }
            if let Err(e) = check_licence(&licence) {
                problems.push(format!("{name}: {e}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "licence boundary violated:\n{}",
        problems.join("\n")
    );
    assert!(
        names.contains("unrar_sys"),
        "the check is not vacuous: {names:?}"
    );
}
