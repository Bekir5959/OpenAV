---
name: audit
description: Full multi-language security and quality audit of this antivirus repository. Runs every available tool per language (Rust - fmt, clippy, tests, cargo-audit, cargo-deny, rustdoc, fuzz build/smoke runs, ASan; C/C++ - clang-tidy, cppcheck, ASan/UBSan tests; YAML/TOML/Markdown linters), inventories unsafe code and FFI boundaries, checks that every parser has a fuzz target, checks malware-safety rules, then runs one independent read-only review on a different model (the `fable-auditor` agent, diff-scoped) and reports findings ordered by severity. Use before opening a PR, after large changes, or when the user asks for an audit/review/security check.
---

# Audit

Produce a single, severity-ordered report of everything wrong with the repository (or with a
branch diff), backed by tool output and file:line evidence. Never fix things silently during an
audit; report first, then fix only what the user approves (or what the task explicitly includes).

All output (report, agent prompts, summary) is in **English**; summarize for the maintainer.

## Scope

- Default: whole repository.
- **When:** after every third completed phase, at the end of the work, and immediately for a phase
  the maintainer marks "audit now" (CLAUDE.md §5, D-95). One audit covers all phases since the
  previous one.
- `audit diff <base>` / scheduled audits: the review stage looks only at `git diff <base>..HEAD`
  and the code it touches, where `<base>` is the commit before the first audited change (record it
  in the audit report); the tool stage still runs on the whole workspace (tools are cheap,
  regressions hide anywhere).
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
| Rust | `cargo fmt --check`, `clippy -D warnings`, `cargo test`, Windows type-check (`x86_64-pc-windows-msvc`, all but `av-rar-worker` and `av-emu-worker`), `cargo deny check` (and for `fuzz/` and `crates/av-rar-worker/fuzz` with `fuzz/deny.toml`), `cargo audit`, `cargo doc -D warnings` |
| RAR licence boundary | `cargo tree -i unrar_sys` lists no `av-` crate but `av-rar-worker` (`unrar-linkage.txt`); `cargo test -p av-rar-worker --test licence_boundary` (D-80) |
| Unsafe | inventory of every `unsafe` occurrence (`unsafe-inventory.txt`); the `clippy::undocumented_unsafe_blocks` lint enforces `// SAFETY:` comments |
| FFI | first-party `extern "C"`/`no_mangle` items, `-sys` crates, crates with native builds via cc/cmake/bindgen (`ffi-surface.txt`) |
| Fuzzing | parser crates without fuzz coverage, doc references to non-existent targets (`fuzz-coverage.txt`), `cargo +nightly fuzz build` (also `--fuzz-dir crates/av-rar-worker/fuzz`), short runs of each target |
| Sanitizers | `cargo +nightly test` with `-Zsanitizer=address` and C/C++ compiled with `-fsanitize=address,undefined` |
| C/C++ first-party | `cppcheck`, `clang-tidy` (bugprone, cert, clang-analyzer, performance) — skipped when there is none |
| C/C++ vendored | informational `cppcheck` over UnRAR in `unrar_sys` (not a gate; we do not patch upstream); `ring`'s C/asm (via libmwemu, only in `av-emu-worker`, dead code, D-106) is listed in `ffi-surface.txt` and not audited further |
| Desktop app (`ui/`, Tauri 2 + HTML/CSS/JS) | `cargo fmt`/`clippy -D warnings`/tests of `av-desktop-model` (incl. the web-source guard: no HTML sinks, no inline script or style attributes, strict CSP, core-only capabilities), Windows clippy of the Tauri shell, `cargo deny`/`cargo audit` of `ui/Cargo.lock`, `node --check` of the front end; review rules in the `web-ui-safety` skill |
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
   a trust boundary too: every frame from the worker is hostile, every byte re-charged. The same
   holds for the emulator worker pipe (`av-emu-proto`, D-102/D-103); in `av-emu-worker` re-check
   the libmwemu constraints of D-107 (no `winver`/download/ISO API, no guest file system, stdio
   isolation, `catch_unwind`) and that `tests/libmwemu_guard.rs` still covers the pinned version.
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

## Stage 3 — independent review (one agent)

Agent budget (`CLAUDE.md` §5, "Agents"): at most **2 agents at a time**, agents
never start agents, never two Fable agents at once, and do small things yourself. Stages 1, 2 and 4
are done by you, not delegated.

Run **one** read-only review on a different model than the one that wrote the code:

1. Call the `fable-auditor` agent (`.claude/agents/fable-auditor.md`) with: the base commit, the phases / work packages covered, the relevant section of the
   phase plan (`docs/PHASE*_PLAN.md` or `.claude/plan.md`), this project's rules (`CLAUDE.md` §5,
   `docs/DECISIONS.md`), and the Stage 1 tool results. Ask for its standard format
   `[CRITICAL/IMPORTANT/MINOR] file:line — problem — why it is wrong — proposed fix`, with unsure
   items marked "suspected", and "clean" if there is nothing.
2. If that agent cannot be loaded, stop and tell the maintainer; do not substitute another agent
   (`general-purpose` is denied in `.claude/settings.json`).

The brief always includes these checks: tests weakened, deleted, skipped or hard-coded to pass
(CLAUDE.md §5 "Test integrity" — report as High/IMPORTANT), leftover placeholders/TODO/fake code,
swallowed errors and fail-open paths, never-silent gaps (Clean + Complete without scanning),
attacker-controlled input that crashes, hangs or bypasses detection, licence boundary (AGPL vs the
permissive RAR crates), and inconsistencies between phases. Do not pass it your own conclusions.

**Never** run the old parallel review with the six imported pr-review-toolkit agents
(`code-reviewer`, `silent-failure-hunter`, `type-design-analyzer`, `pr-test-analyzer`,
`comment-analyzer`, `code-simplifier`). They are archived in `docs/review-agents/` (outside `.claude/agents/`, so
Claude Code never loads or auto-invokes them) and serve only as reference text; to use one for an
explicit, narrow maintainer request, pass its file to a single agent, within the 2-agent limit.

If a finding cannot be fixed after two different attempts, follow the escalation rule: write
`.claude/escalations/<date>-<topic>.md` (goal, error output, what was tried and why it failed,
relevant files) and hand it to `fable-solver`.

## Stage 4 — report

Verify every agent finding against the code before including it (agents can be wrong). Map
CRITICAL/IMPORTANT/MINOR to the severities below. CRITICAL and IMPORTANT findings are fixed before
the next phase starts; MINOR ones are listed for the maintainer, who decides. Then write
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
