// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Golden parity of `av_ml::features` with thrember (EMBER2024 feature version 3), D-122.
//!
//! The goldens were produced by `tools/ember-golden/thrember_golden.py` (thrember pinned to
//! commit 0ef753e, pefile 2024.8.26, signify 0.7.1; see that directory's README). Python is not
//! needed here: these tests only read the committed files.
//!
//! * `extraction.json`: thrember's raw features and vector hashes for every file of the
//!   generated corpus (`tests/corpus`). Vectorizing thrember's raw features must reproduce
//!   thrember's vector bit for bit; our extraction must equal thrember's raw features except
//!   for the deviations listed in [`DEVIATIONS`] (each asserted precisely, see
//!   `docs/PHASE7_FEATURES.md`).
//! * `vectorize_cases.json`: hand-written raw records exercising vectorizer edge cases.
//! * `ember_challenge.json` (ignored test, needs the dataset): hashes of every 16th line of
//!   EMBER2024's `challenge.zip` and of thrember's vector for it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod corpus;

use std::collections::BTreeMap;

use av_core::{Budget, ScanLimits};
use av_ml::features::{DIM, GROUP_DIMS, RawFeatures, extract, vectorize};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct ExtractionGolden {
    dim: usize,
    cases: BTreeMap<String, ExtractionCase>,
}

#[derive(Deserialize)]
struct ExtractionCase {
    sha256: String,
    raw: serde_json::Value,
    vector_sha256: String,
    groups: Vec<String>,
}

fn golden() -> ExtractionGolden {
    serde_json::from_str(include_str!("golden/extraction.json")).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn vec_sha256(v: &[f32]) -> String {
    let bytes: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
    hex(&Sha256::digest(&bytes))
}

fn group_hashes(v: &[f32]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    for (_, dim) in GROUP_DIMS {
        out.push(vec_sha256(&v[start..start + dim])[..16].to_owned());
        start += dim;
    }
    out
}

/// Names of the groups whose hashes differ.
fn differing_groups(v: &[f32], want: &[String]) -> Vec<&'static str> {
    group_hashes(v)
        .iter()
        .zip(want)
        .zip(GROUP_DIMS)
        .filter(|((a, b), _)| a != b)
        .map(|(_, (name, _))| name)
        .collect()
}

/// Listed extraction deviations (docs/PHASE7_FEATURES.md, D-122): (corpus file, pefile warning
/// thrember reports and we do not, its column in the `pefilewarnings` group). These come from
/// data directories our reader does not parse (resources, TLS). Each is asserted exactly: the
/// raw features equal thrember's without that warning, and the vector differs in exactly that
/// column and the warning-count column.
const DEVIATIONS: &[(&str, &str, usize)] = &[
    (
        "resource_invalid.exe",
        "Invalid resources directory. Can't read...",
        51,
    ),
    (
        "tls_invalid.exe",
        "Invalid TLS information. Can't read...",
        53,
    ),
];

/// Offset of the `pefilewarnings` group in the vector.
const WARNINGS_OFFSET: usize = DIM - 88;

fn budget() -> Budget {
    Budget::new(ScanLimits::default())
}

#[test]
fn vectorizing_thrember_raw_features_is_bit_exact() {
    let g = golden();
    assert_eq!(g.dim, DIM);
    for (name, case) in &g.cases {
        let raw: RawFeatures = serde_json::from_value(case.raw.clone())
            .unwrap_or_else(|e| panic!("{name}: golden raw does not parse: {e}"));
        let v = vectorize(&raw);
        assert_eq!(v.len(), DIM);
        assert_eq!(
            vec_sha256(&v),
            case.vector_sha256,
            "{name}: vector differs in groups {:?}",
            differing_groups(&v, &case.groups)
        );
    }
}

/// JSON pointers of the leaves where two raw-feature documents differ.
fn diff(a: &serde_json::Value, b: &serde_json::Value, path: &str, out: &mut Vec<String>) {
    use serde_json::Value;
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let null = Value::Null;
                diff(
                    x.get(k).unwrap_or(&null),
                    y.get(k).unwrap_or(&null),
                    &format!("{path}/{k}"),
                    out,
                );
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                diff(p, q, &format!("{path}/{i}"), out);
            }
        }
        (Value::Number(x), Value::Number(y)) => {
            if x.as_f64() != y.as_f64() || x.as_u64() != y.as_u64() && x.is_u64() && y.is_u64() {
                out.push(format!("{path}: {x} vs {y}"));
            }
        }
        _ if a != b => out.push(format!("{path}: {a} vs {b}")),
        _ => {}
    }
}

#[test]
fn extraction_matches_thrember_on_the_generated_corpus() {
    let g = golden();
    let corpus = corpus::corpus();
    let names: Vec<&String> = corpus.iter().map(|(n, _)| n).collect();
    let golden_names: Vec<&String> = g.cases.keys().collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(
        sorted, golden_names,
        "corpus and goldens list different files"
    );
    let mut failures = Vec::new();
    let mut differing_dims = 0usize;
    let mut expected_dims = 0usize;
    for (name, data) in &corpus {
        let case = &g.cases[name];
        assert_eq!(
            hex(&Sha256::digest(data)),
            case.sha256,
            "{name}: corpus generator changed"
        );
        let ours = extract(data, &budget()).unwrap();
        let golden_raw: RawFeatures = serde_json::from_value(case.raw.clone()).unwrap();
        // The listed deviation for this file, applied to thrember's output.
        let listed: Vec<&(&str, &str, usize)> =
            DEVIATIONS.iter().filter(|(n, ..)| n == name).collect();
        let mut expected = golden_raw.clone();
        let mut want_dims: Vec<usize> = Vec::new();
        for (_, warning, column) in &listed {
            assert!(
                expected.pefilewarnings.iter().any(|w| w == warning),
                "{name}: listed deviation no longer occurs in the golden"
            );
            expected.pefilewarnings.retain(|w| w != warning);
            want_dims.push(WARNINGS_OFFSET + column);
        }
        if !listed.is_empty() {
            want_dims.push(DIM - 1);
        }
        // Normalise both through our types (int/float spelling) before diffing.
        let mut d = Vec::new();
        diff(
            &serde_json::to_value(&expected).unwrap(),
            &serde_json::to_value(&ours).unwrap(),
            "",
            &mut d,
        );
        if !d.is_empty() {
            failures.push(format!("{name}:\n  {}", d.join("\n  ")));
        }
        let ov = vectorize(&ours);
        let gv = vectorize(&golden_raw);
        let dims: Vec<usize> = (0..DIM)
            .filter(|i| ov[*i].to_bits() != gv[*i].to_bits())
            .collect();
        want_dims.sort_unstable();
        assert_eq!(dims, want_dims, "{name}: differing vector dimensions");
        differing_dims += dims.len();
        expected_dims += want_dims.len();
    }
    assert!(
        failures.is_empty(),
        "extraction differs from thrember:\n{}",
        failures.join("\n")
    );
    assert_eq!(differing_dims, expected_dims);
    let total = corpus.len() * DIM;
    eprintln!(
        "extraction parity: {} files, {differing_dims} of {total} dimensions differ ({:.6}%), \
         all listed",
        corpus.len(),
        100.0 * differing_dims as f64 / total as f64
    );
}

#[derive(Deserialize)]
struct EmberGolden {
    source: EmberSource,
    lines: Vec<EmberLine>,
}

#[derive(Deserialize)]
struct EmberSource {
    sha256: String,
    lines: usize,
    every: usize,
}

#[derive(Deserialize)]
struct EmberLine {
    line_sha256: String,
    vector_sha256: String,
    groups: Vec<String>,
}

/// Vectorization parity on EMBER2024 dataset lines (thrember's own raw features). Needs the
/// dataset, which never enters the repository: `AV_EMBER_CHALLENGE=<path to challenge.zip>`
/// (default: the git-ignored `data/challenge.zip` of the workspace). `AV_EMBER_GOLDEN` may point
/// to a golden file made with `thrember_golden.py ember --every 1` for a full-set check.
#[test]
#[ignore = "needs the EMBER2024 challenge.zip dataset (git-ignored /data, AV_EMBER_CHALLENGE)"]
fn vectorization_matches_thrember_on_ember2024_challenge_lines() {
    use std::io::Read as _;
    let default_zip = concat!(env!("CARGO_MANIFEST_DIR"), "/../../data/challenge.zip");
    let zip_path = std::env::var("AV_EMBER_CHALLENGE").unwrap_or_else(|_| default_zip.to_owned());
    let golden_text = match std::env::var("AV_EMBER_GOLDEN") {
        Ok(p) => std::fs::read_to_string(p).unwrap(),
        Err(_) => include_str!("golden/ember_challenge.json").to_owned(),
    };
    let golden: EmberGolden = serde_json::from_str(&golden_text).unwrap();
    let bytes = std::fs::read(&zip_path).unwrap_or_else(|e| panic!("{zip_path}: {e}"));
    assert_eq!(
        hex(&Sha256::digest(&bytes)),
        golden.source.sha256,
        "a different challenge.zip"
    );
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut want = golden.lines.iter();
    let (mut index, mut checked) = (0usize, 0usize);
    let mut failures = Vec::new();
    for i in 0..archive.len() {
        let mut member = archive.by_index(i).unwrap();
        if member.is_dir() {
            continue;
        }
        let mut text = Vec::new();
        member.read_to_end(&mut text).unwrap();
        let mut lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
        if lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        for line in lines {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if index % golden.source.every == 0 {
                let w = want.next().expect("more sampled lines than goldens");
                assert_eq!(
                    hex(&Sha256::digest(line)),
                    w.line_sha256,
                    "line {index} differs"
                );
                let raw: RawFeatures = serde_json::from_slice(line)
                    .unwrap_or_else(|e| panic!("line {index} does not parse: {e}"));
                let v = vectorize(&raw);
                if vec_sha256(&v) != w.vector_sha256 {
                    failures.push(format!(
                        "line {index}: {:?}",
                        differing_groups(&v, &w.groups)
                    ));
                }
                checked += 1;
            }
            index += 1;
        }
    }
    assert_eq!(index, golden.source.lines);
    assert!(want.next().is_none(), "goldens left over");
    assert!(
        failures.is_empty(),
        "{} of {checked} lines differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(checked, golden.lines.len());
}

#[derive(Deserialize)]
struct CasesGolden {
    cases: Vec<VectorCase>,
}

#[derive(Deserialize)]
struct VectorCase {
    line_sha256: String,
    /// Non-zero entries as (index, f32 bit pattern).
    vector: Vec<(usize, u32)>,
}

#[test]
fn vectorizer_edge_cases_match_thrember() {
    let golden: CasesGolden =
        serde_json::from_str(include_str!("golden/vectorize_cases.json")).unwrap();
    let lines: Vec<&str> = include_str!("golden/vectorize_cases.jsonl")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(lines.len(), golden.cases.len());
    assert!(lines.len() >= 6);
    for (i, (line, case)) in lines.iter().zip(&golden.cases).enumerate() {
        assert_eq!(
            hex(&Sha256::digest(line.as_bytes())),
            case.line_sha256,
            "case {i}"
        );
        let raw: RawFeatures = serde_json::from_str(line).unwrap();
        let v = vectorize(&raw);
        let mut want = vec![0u32; DIM];
        for (idx, bits) in &case.vector {
            want[*idx] = *bits;
        }
        let got: Vec<u32> = v.iter().map(|x| x.to_bits()).collect();
        let diffs: Vec<usize> = (0..DIM).filter(|j| got[*j] != want[*j]).collect();
        assert!(diffs.is_empty(), "case {i}: dimensions {diffs:?} differ");
    }
}
