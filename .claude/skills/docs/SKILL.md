---
name: docs
description: Keeps this repository's documentation in sync with the code. Reads the code and updates README.md, docs/ARCHITECTURE.md (including the language map and crate table), CLAUDE.md's language map, and in-code docs (rustdoc for Rust, Doxygen for C/C++ when present). Use after changing public APIs, adding crates/modules/languages/native dependencies, finishing a phase, or when the user asks to update docs.
---

# Docs

Documentation must describe the code as it **is**, in **English** (D-23). Summarize for the
maintainer what changed. Never rewrite history in `docs/DECISIONS.md` (append only).

## 1. Gather facts (do not write from memory)

```sh
.claude/skills/docs/scripts/inventory.sh      # languages, build systems, crates, FFI/native, fuzz targets, public API counts
git diff --stat <base>...HEAD                 # what changed, if updating for a branch
```

Then read the changed crates' `lib.rs`/`main.rs` and public items. Facts beat old prose: if a doc
says something the code contradicts, the doc is wrong (or the code is — then report it instead of
"fixing" the doc).

## 2. Update these files

| File | Keep current |
|---|---|
| `README.md` | one-paragraph purpose, status (phase), build/test commands, doc index table, license (the `## Lisans` section is fixed maintainer text in Turkish — the only non-English text allowed, D-63; do not translate or reword it) |
| `docs/ARCHITECTURE.md` | **Language map** (every language/native component: where, what it does, how it is built, FFI mechanism), process model, crate table (every crate incl. test-only ones), data flows, dev/test environment |
| `CLAUDE.md` §2–§4 | language map table, crate table, build/test commands — same facts as ARCHITECTURE, shorter |
| `docs/COVERAGE.md` | only when detections changed (status, module, rule ID, test ID) |
| `docs/THREAT_MODEL.md` | a section for every new module (bypass / weaponize / failure / blind spot) |
| `docs/DECISIONS.md` | append a new D-xx entry for any new decision you made |
| `.claude/skills/audit/` | if a new language/tool appeared, extend `run-tools.sh` and the SKILL table |

When a **new language** appears: add it to both language maps, add build/lint/test commands to
CLAUDE.md §4, extend the audit script, and add (import or write) a language skill under
`.claude/skills/` with its source/license in `.claude/THIRD_PARTY.md`.

## 3. In-code documentation

- **Rust (rustdoc):** every crate starts with `//!` docs (purpose, platform notes, untrusted-input
  note and its fuzz target name: "covered by the `<target>` fuzz target"). Every `pub` item has a
  `///` doc. Fallible functions have `# Errors`; functions that can panic (tests only) `# Panics`;
  `unsafe fn` has `# Safety`. Use intra-doc links (`[`Budget`]`) so rustdoc checks them.
- **C/C++ (Doxygen, when first-party C/C++ exists):** `/** @brief … @param … @return … */` on every
  exported function; document ownership (`@param[in,out]`, who frees), buffer-length contracts and
  error codes. Generate with `doxygen` if a `Doxyfile` exists.
- **Other languages:** that language's standard doc format.
- Comments explain *why*, not *what*. Delete stale comments rather than leaving them wrong.

## 4. Verify

```sh
.claude/skills/docs/scripts/check-docs.sh   # rustdoc -D warnings, crate docs present, relative links, no non-English text
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
```

Summarize for the maintainer: which documents changed and why, anything in the code that
contradicts the documented design (these are findings, not doc edits).
