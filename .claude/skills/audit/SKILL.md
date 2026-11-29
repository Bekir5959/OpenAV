---
name: audit
description: Full multi-language security and quality audit of this antivirus repository. Runs every available tool per language (Rust - fmt, clippy, tests, cargo-audit, cargo-deny, rustdoc, fuzz build/smoke runs, ASan; C/C++ - clang-tidy, cppcheck, ASan/UBSan tests; YAML/TOML/Markdown linters), inventories unsafe code and FFI boundaries, checks that every parser has a fuzz target, checks malware-safety rules, then runs the pr-review-toolkit agents for a full review and reports findings ordered by severity. Use before opening a PR, after large changes, or when the user asks for an audit/review/security check.
---

# Audit

Produce a single, severity-ordered report of everything wrong with the repository (or with a
branch diff), backed by tool output and file:line evidence. Never fix things silently during an
audit; report first, then fix only what the user approves (or what the task explicitly includes).

All output (report, agent prompts, summary) is in **English**; summarize for the maintainer.

## Scope

- Default: whole repository.
- `audit diff` / when on a feature branch: focus review agents on `git diff <base>...HEAD`, but
  still run the tool stage on the whole workspace (tools are cheap, regressions hide anywhere).
- `audit quick`: tool stage with `--quick` (no sanitizers, no fuzz runs, no vendored cppcheck).

## Stage 1 — tools (deterministic)

Run from the repository root:

```sh
.claude/skills/audit/scripts/run-tools.sh            # full: sanitizers + 20 s per fuzz target
.claude/skills/audit/scripts/run-tools.sh --quick    # fast pass
```

It writes logs and `summary.tsv` to `target/audit/` (git-ignored) and prints a table. It covers:

| Area | Checks |
|---|---|
| Rust | `cargo fmt --check`, `clippy -D warnings`, `cargo test`, Windows type-check (`x86_64-pc-windows-msvc`, all but `av-rar-worker`), `cargo deny check` (and for `fuzz/` and `crates/av-rar-worker/fuzz` with `fuzz/deny.toml`), `cargo audit`, `cargo doc -D warnings` |
| RAR licence boundary | `cargo tree -i unrar_sys` lists no `av-` crate but `av-rar-worker` (`unrar-linkage.txt`); `cargo test -p av-rar-worker --test licence_boundary` (D-80) |
| Unsafe | inventory of every `unsafe` occurrence (`unsafe-inventory.txt`); the `clippy::undocumented_unsafe_blocks` lint enforces `// SAFETY:` comments |
| FFI | first-party `extern "C"`/`no_mangle` items, `-sys` crates, crates with native builds via cc/cmake/bindgen (`ffi-surface.txt`) |
| Fuzzing | parser crates without fuzz coverage, doc references to non-existent targets (`fuzz-coverage.txt`), `cargo +nightly fuzz build` (also `--fuzz-dir crates/av-rar-worker/fuzz`), short runs of each target |
| Sanitizers | `cargo +nightly test` with `-Zsanitizer=address` and C/C++ compiled with `-fsanitize=address,undefined` |
| C/C++ first-party | `cppcheck`, `clang-tidy` (bugprone, cert, clang-analyzer, performance) — skipped when there is none |
| C/C++ vendored | informational `cppcheck` over UnRAR in `unrar_sys` (not a gate; we do not patch upstream) |
| Licensing | `reuse lint` (every file has SPDX licence and copyright information, via header or `REUSE.toml`; D-63) |
| Other files | `actionlint`, `taplo fmt --check`, `markdownlint` when installed |
| Malware safety | no committed executables/archives, no literal EICAR string in tracked files |

If a tool is missing, the script records `SKIPPED (reason)`. Install it if the environment allows
(`cargo install --locked cargo-audit cargo-deny cargo-fuzz`, `rustup toolchain install nightly`,
`apt-get install clang-tidy cppcheck`), otherwise report the gap as a finding.

## Stage 2 — manual review (you)

Read the logs, then review these areas yourself:

1. **Unsafe code** — for each item in `unsafe-inventory.txt`: is the `// SAFETY:` comment true?
   Are invariants documented on `unsafe fn`? Is the block minimal? Use the `unsafe-checker` skill's
   rules (`.claude/skills/unsafe-checker/`).
2. **FFI boundaries** — for every boundary in `ffi-surface.txt` and every Win32/COM call: ownership
   and allocator of every pointer, null checks, explicit buffer lengths, every error return/HRESULT
   checked, no panic can unwind across the boundary (`catch_unwind` on exports and callbacks),
   callbacks can abort work. For C/C++ consult the `c-cpp-safety` skill. Known upstream issue to
   re-check: `unrar_sys/build.rs` uses host `cfg!(windows)` (breaks cross-compilation of
   `av-rar-worker`) and builds UnRAR with warnings disabled; `unrar::read()` has no size cap (we
   must use our own wrapper, D-19). The scanner ↔ RAR worker pipe (`av-rar-proto`, D-80..D-82) is
   a trust boundary too: every frame from the worker is hostile, every byte re-charged.
3. **Untrusted input** — every parser: budgets (`av_core::Budget`) applied to real bytes, no
   unbounded allocation from declared sizes, no recursion without depth limit, fuzz target exists
   and its assertions are meaningful.
4. **Project invariants** (`CLAUDE.md` §5, `docs/DECISIONS.md`): no `unwrap/expect/panic` outside
   tests, handle-based file operations, no data leaves the machine, verdict ≠ action, benign signals
   capped, EICAR assembled at run time, simulators locked.
5. **Test integrity** (`CLAUDE.md` §5) — read `test-integrity.txt` and the test diff since the
   base: any deleted test, new `#[ignore]`, removed or loosened assertion (`assert!` →
   weaker/none, exact value → range, `is_err()` instead of a specific error), shrunk input, raised
   timeout/limit, widened allowlist, `continue-on-error`, or platform skip is a **High** finding
   unless the commit message documents an intentional behaviour change and the new assertion is at
   least as strict. List every changed test expectation in the report, justified or not.
6. **Supply chain** — new dependencies: license (cargo-deny; GPL/AGPL/LGPL stay banned for
   dependencies, D-04), maintenance, native code, build scripts that download things.
7. **Licensing** (D-63) — the project is AGPL-3.0-or-later with the §7 additional permission in
   `LICENSE-EXCEPTION`; new first-party files carry the SPDX header (or a `REUSE.toml` entry);
   third-party files keep their own licence and get no project header; licence texts live only in
   `LICENSES/` (plus the root `LICENSE` and `LICENSE-EXCEPTION`; D-70: no second licence folder);
   the RAR worker and RAR protocol crates stay `MIT OR Apache-2.0` and must not depend on any AGPL
   workspace crate.

## Stage 3 — review agents (pr-review-toolkit)

Launch these agents from `.claude/agents/` **in parallel** (one message, multiple Agent calls).
Brief each in English with: the scope (files or diff range), this project's rules (point them at
`CLAUDE.md` §5 and `docs/DECISIONS.md`), and ask for findings with file:line, severity and a
concrete failure scenario. Do not pass them your own conclusions. Tell `code-reviewer` and
`pr-test-analyzer` explicitly to check whether any test was weakened to make it pass (§5 "Test
integrity") and to report it as High.

| Agent | Focus here |
|---|---|
| `code-reviewer` | correctness, project-rule violations, security bugs |
| `silent-failure-hunter` | swallowed errors, `unwrap_or_default` on security paths, ignored `Result`s, fail-open behavior |
| `type-design-analyzer` | invariants in `av-core` types (Signal, Budget, ScanStatus, Policy), illegal states |
| `pr-test-analyzer` | missing tests: limits, malformed input, EICAR variants, Windows-only paths |
| `comment-analyzer` | stale or wrong comments/rustdoc, docs that contradict code |
| `code-simplifier` | only after the above; optional |

The imported agents carry TypeScript-flavoured examples; tell them the codebase is Rust.

## Stage 4 — report

Verify every agent finding against the code before including it (agents can be wrong). Then write
the report (default `target/audit/REPORT.md`; commit it to `docs/audits/<date>.md` only if the user
asks) with this structure:

```markdown
# Audit report — <date> — <scope>
## Summary            (counts per severity, tool table from summary.tsv)
## Critical           (exploitable / data loss / malware-safety violations)
## High               (security weaknesses, CI-breaking, missing fuzz targets for live parsers)
## Medium             (robustness, missing tests, risky dependencies)
## Low                (style, docs, minor)
## Info               (inventories, skipped tools, upstream issues we cannot fix)
```

Each finding: `ID`, title, `file:line`, evidence (tool log line or code excerpt), impact, concrete
fix. Severity rules: anything that lets attacker-controlled input crash, hang or take over the
scanner, or that violates the malware-safety rules, is at least High.

Finally summarize for the maintainer: counts, the top findings, and what you recommend
fixing first.
