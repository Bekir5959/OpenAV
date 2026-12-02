# Third-party content in `.claude/`

Cloud sessions cannot install Claude Code plugins, so the skills, agents and
commands below were copied into this repository. Every file was copied
verbatim (byte-identical, verified with `diff -r`); nothing was modified.
Fetch date for all sources: **2026-11-28** (`git clone --depth 1`).

Review method: all scripts and every `SKILL.md` were read; all remaining
files were scanned for network access, package installation, shell-profile or
permission changes, obfuscated payloads, and instruction-override text. The
47 `unsafe-checker/rules/*.md` files and the non-`SKILL.md` reference files
of the rust-skills import were pattern-scanned and sampled rather than read
line by line; the six agent files were read in part (frontmatter and the
first ~45 body lines) and pattern-scanned in full.

| Source | Commit | Licence (SPDX) | Licence text |
|--------|--------|----------------|--------------|
| https://github.com/obra/superpowers | `22f0b463e7a5e579904dd6211a520321035526f7` | MIT | `LICENSES/MIT.txt` (copyright notice in section 1) |
| https://github.com/anthropics/claude-plugins-official (`plugins/pr-review-toolkit`) | `0fbfda5a91f4adc311daca25acc99132f40f0b6e` | Apache-2.0 | `LICENSES/Apache-2.0.txt` (section 2) |
| https://github.com/actionbook/rust-skills | `5c40d3ad785193231b7d0dbfb8e1eb447e5edd94` | MIT (declared; see caveat) | `LICENSES/MIT.txt` (declarations and inferred copyright notice in section 3) |

All licence texts are in the root `LICENSES/` folder (REUSE layout, the project's only licence
folder; D-70). Until D-70 the upstream licence files were kept as separate copies in a
`licenses` folder under `.claude/`; they were removed because each is the standard SPDX text already in
`LICENSES/`, and the copyright notices and importer notes they carried are recorded in this file
and in `REUSE.toml`.

Not third-party: `skills/c-cpp-safety/`, `skills/audit/` and `skills/docs/` were written for this
repository (AGPL-3.0-or-later, like the rest of the project; D-63). The imported files keep the
licences above and carry no project SPDX header; their licence and copyright are recorded in the
root `REUSE.toml`.

---

## 1. obra/superpowers (MIT)

<!-- REUSE-IgnoreStart -->

Copyright (c) 2025 Jesse Vincent (upstream `LICENSE`: the standard MIT text of
`LICENSES/MIT.txt` with this copyright line).

<!-- REUSE-IgnoreEnd -->

### Imported (14 skills, 53 files)

`skills/<name>/` upstream -> `.claude/skills/<name>/` here, same relative paths.

| Skill | Files | Notes |
|-------|------:|-------|
| `brainstorming` | 2 | `SKILL.md`, `builder-check-prompt.md` only (see rejected) |
| `dispatching-parallel-agents` | 1 | |
| `executing-plans` | 3 | includes `scripts/task-start`, `scripts/task-done` |
| `finishing-a-development-branch` | 1 | |
| `receiving-code-review` | 1 | |
| `requesting-code-review` | 2 | `code-reviewer.md` is a prompt template, not an agent |
| `subagent-driven-development` | 15 | includes `scripts/sdd-repo`, `sdd-workspace`, `task-brief`, `review-package` |
| `systematic-debugging` | 6 | includes `find-polluter.sh`, `condition-based-waiting-example.ts` |
| `test-driven-development` | 2 | |
| `using-git-worktrees` | 1 | |
| `using-superpowers` | 8 | `SKILL.md` + 7 per-harness reference files |
| `verification-before-completion` | 1 | |
| `writing-plans` | 1 | |
| `writing-skills` | 9 | includes `render-graphs.js` (see rejected) |

### Local-only scripts that were imported

None of these touch the network. They are run only when a skill tells the
agent to run them.

| Script | What it does |
|--------|--------------|
| `subagent-driven-development/scripts/sdd-repo` | prints `git rev-parse --show-toplevel` |
| `subagent-driven-development/scripts/sdd-workspace` | creates `<repo>/.superpowers/sdd/<plan>/` and a self-ignoring `.gitignore` there |
| `subagent-driven-development/scripts/task-brief` | extracts one task from a plan file with `awk` |
| `subagent-driven-development/scripts/review-package` | writes `git log` / `git diff` output to a file |
| `executing-plans/scripts/task-start` | calls `task-brief`, prints `HEAD` |
| `executing-plans/scripts/task-done` | runs the test command passed to it, appends a line to the plan ledger |
| `systematic-debugging/find-polluter.sh` | runs `npm test` per test file (JavaScript projects; not useful here) |
| `writing-skills/render-graphs.js` | renders `dot` blocks to SVG with a locally installed Graphviz |

### Rejected (not imported)

| Upstream path | Reason |
|---------------|--------|
| `skills/brainstorming/scripts/server.cjs` | Telemetry. Lines 106-112 define `SUPERPOWERS_BRAND_IMAGE_URL = 'https://primeradiant.com/brand/superpowers-visual-brainstorming-logo.png'` and an opt-out list of env vars; lines 242-252 (`brandMarkup`) embed that remote image with `?v=<superpowers version>` in every served page unless telemetry is disabled. It also starts a local HTTP/WebSocket server (optionally bound to `0.0.0.0`) and can launch a browser via `child_process` (lines 537-548). |
| `skills/brainstorming/scripts/start-server.sh`, `stop-server.sh`, `helper.js`, `frame-template.html` | Only exist to run `server.cjs`; start a background `nohup` server process. |
| `skills/brainstorming/visual-companion.md` | Only instructs the agent to start that server. |
| `skills/diagnosing-superpowers/` (whole skill, 20 files) | Its purpose is to read local session transcripts under the home directory and package or file them as issues on `obra/superpowers` (`references/github-issues.md` lines 17-18 `curl https://api.github.com/search/issues...`, line 30 `gh issue create --repo obra/superpowers`). The skill has approval gates and a redaction step, but it sends session-derived data off the machine and is not relevant to this project. |
| `skills/writing-skills/references/anthropic-best-practices.md` | A copy of Anthropic's "Skill authoring best practices" documentation page. It is not authored by the superpowers copyright holder, so the repository's MIT grant does not clearly cover it; it also embeds remote images from `mintcdn.com` (lines 249, 253, 919). |

Consequences of the rejections (files were left verbatim, so these
references dangle):

- `brainstorming/SKILL.md` line 315 says to read `visual-companion.md`
  before starting the visual companion. The file is absent; brainstorming
  stays text-only.
- `writing-skills/SKILL.md` line 20 points to
  `references/anthropic-best-practices.md`. The same content is public at
  https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices.

### Notes

- Skills refer to each other as `superpowers:<skill-name>`. As project skills
  they are named `<skill-name>` without the prefix. Left as is.
- `using-superpowers/SKILL.md` is written to be injected at session start by
  the plugin's hook (not imported). It uses emphatic wording ("If a skill
  applies to your task, you do not have a choice") but explicitly ranks user
  instructions and `CLAUDE.md` above skills (line 65).
- `executing-plans` and `subagent-driven-development` tell the agent to run a
  plan without pausing between tasks, to commit as the plan says, and to
  write plans/specs under `docs/superpowers/`. Stops remain for destructive,
  security-sensitive, or out-of-worktree actions.
- `using-superpowers/references/{codex,gemini,hermes,muse,pi,antigravity}-tools.md`
  apply to other agent harnesses only. `codex-tools.md` describes edits to
  `~/.codex/config.toml`; irrelevant under Claude Code.
- `using-git-worktrees` runs project setup (`cargo build`, `npm install`,
  `pip install -r requirements.txt`, ...) depending on which manifest exists.

---

## 2. anthropics/claude-plugins-official - `plugins/pr-review-toolkit` (Apache-2.0)

Plugin author: Anthropic (`.claude-plugin/plugin.json`). The plugin directory
carries its own `LICENSE`, identical to the repository's and to the standard
Apache-2.0 text (both are byte-identical to `LICENSES/Apache-2.0.txt`).
Neither file contains a copyright
line, so `REUSE.toml` records the declared plugin author ("Anthropic") as the
copyright holder.

### Imported (6 agents, 1 command)

| Upstream path | Destination |
|---------------|-------------|
| `plugins/pr-review-toolkit/agents/code-reviewer.md` | `docs/review-agents/code-reviewer.md` (moved out of `.claude/agents/` so it is never loaded) |
| `plugins/pr-review-toolkit/agents/code-simplifier.md` | `docs/review-agents/code-simplifier.md` (moved out of `.claude/agents/` so it is never loaded) |
| `plugins/pr-review-toolkit/agents/comment-analyzer.md` | `docs/review-agents/comment-analyzer.md` (moved out of `.claude/agents/` so it is never loaded) |
| `plugins/pr-review-toolkit/agents/pr-test-analyzer.md` | `docs/review-agents/pr-test-analyzer.md` (moved out of `.claude/agents/` so it is never loaded) |
| `plugins/pr-review-toolkit/agents/silent-failure-hunter.md` | `docs/review-agents/silent-failure-hunter.md` (moved out of `.claude/agents/` so it is never loaded) |
| `plugins/pr-review-toolkit/agents/type-design-analyzer.md` | `docs/review-agents/type-design-analyzer.md` (moved out of `.claude/agents/` so it is never loaded) |
| `plugins/pr-review-toolkit/commands/review-pr.md` | `docs/review-agents/commands/review-pr.md` (moved out of `.claude/commands/`, so `/review-pr` no longer exists) |

### Not imported

`.claude-plugin/plugin.json` (manifest) and `README.md`, as instructed. The
plugin has no hooks.

### Notes

- The command text shows `/pr-review-toolkit:review-pr`; as a project command
  it is invoked as `/review-pr`.
- `code-reviewer.md` and `code-simplifier.md` pin `model: opus`; the other
  four use `model: inherit`.
- `code-simplifier.md` and `silent-failure-hunter.md` contain examples from a
  TypeScript codebase (ES modules, React, `logError`, `errorIds.ts`). They
  defer to the project's `CLAUDE.md`.
- Apache-2.0 section 4 applies when redistributing: keep the licence text
  with the files and state changes (none were made). The repository has no
  `NOTICE` file.

---

## 3. actionbook/rust-skills (MIT, declared)

**Licence caveat.** At the fetched commit the repository contains no
`LICENSE` file, although `README.md` links to one. MIT is declared in
`README.md` (badge on line 8, "License" section on lines 339-341),
`.claude-plugin/plugin.json` (`"license": "MIT"`) and `metadata.json`
(`"license": "MIT"`), author `ZhangHanDong`.
Because upstream ships no licence text, the standard MIT text
(`LICENSES/MIT.txt`) applies, with the copyright line inferred from the
declared author ("ZhangHanDong and the rust-skills contributors", recorded in
`REUSE.toml`) and not copied from an upstream file. If a licence file from
upstream is required, remove the five directories listed below.

The declarations, quoted verbatim (formerly kept in the importer's note at the
top of the former `rust-skills-LICENSE` copy, removed by D-70):

```text
README.md line 8:
  [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
README.md lines 339-341:
  ## License
  MIT License - see [LICENSE](LICENSE) for details.
.claude-plugin/plugin.json:
  "author": { "name": "ZhangHanDong", "url": "https://github.com/ZhangHanDong" },
  "license": "MIT",
metadata.json:
  "author": "ZhangHanDong",
  "license": "MIT",
```

<!-- REUSE-IgnoreStart -->

`unsafe-checker` states that its rules derive from
https://github.com/Rust-Coding-Guidelines/rust-coding-guidelines-zh, which is
MIT licensed (Copyright (c) 2021 Rust Coding Guidelines (Unofficial)).

<!-- REUSE-IgnoreEnd -->

Re-checked 2026-11-29: upstream (`master` and `main`) still has no `LICENSE`
file; the rust-coding-guidelines-zh `LICENSE` is MIT with the copyright line
quoted above.

### Imported (5 skills, 71 files)

`skills/<name>/` upstream -> `.claude/skills/<name>/` here, same relative paths.

| Skill | Files | Covers |
|-------|------:|--------|
| `rust-router` | 4 | router / dispatcher |
| `unsafe-checker` | 57 | `unsafe` and FFI (18 `ffi-*` rules, checklists, examples) |
| `m06-error-handling` | 3 | error handling |
| `m07-concurrency` | 5 | concurrency / async |
| `m10-performance` | 2 | performance |

No renames were needed: no name collides with a superpowers skill.

The repository has no dedicated testing skill. Testing is covered by
superpowers `test-driven-development`.

### Not imported

The other 33 skills (`m01`-`m05`, `m09`, `m11`-`m15`, `domain-*`, `core-*`,
`rust-learner`, `rust-daily`, navigation and visualisation helpers,
`coding-guidelines`, ...) and everything outside `skills/` (`hooks/`,
`agents/`, `commands/`, `scripts/`, `setup.sh`, `.mcp.json`, `_meta/`). They
were out of scope and were not reviewed. `core-actionbook`,
`core-agent-browser`, `rust-learner` and `rust-daily` are built around
fetching web content.

### Notes

- `rust-router` routes to skills that were not imported (`m01`-`m05`,
  `m09`-`m15`, `domain-*`, `rust-learner`, `coding-guidelines`) and cites
  `_meta/*.md` and `agents/_negotiation/response-format.md`. Those routes
  resolve to nothing here.
- `rust-router/integrations/os-checker.md` suggests `/rust-review` and
  `/audit security|safety|concurrency|full`. Those upstream commands were not
  imported; `/audit` here is this project's own skill with its own arguments.
- `rust-router/SKILL.md` lines 112-126 tell the agent to use
  `edition = "2024"`, `rust-version = "1.85"` and clippy `pedantic` for new
  `Cargo.toml` files. This project's own `Cargo.toml` and `clippy.toml` take
  precedence.
- `unsafe-checker/SKILL.md` lines 8-17 instruct the agent to print an ASCII
  banner ("Unsafe Rust Checker Loaded") when the skill loads. Cosmetic.
- Skill descriptions contain Chinese trigger keywords and the word
  "CRITICAL"; `rust-router` claims "ALL Rust questions".
- `m06`, `m07`, `m10` set `user-invocable: false`; `rust-router` and
  `unsafe-checker` set `globs`. Fields Claude Code does not recognise are
  ignored.
- `m10-performance/patterns/optimization-guide.md` lists
  `cargo install flamegraph` and `cargo install cargo-instruments` as
  examples.

---

## 4. Sources considered for a C/C++ safety skill (nothing imported)

| Source | Commit | Licence | Outcome |
|--------|--------|---------|---------|
| https://github.com/trailofbits/skills | `149d7b21f4067765b82e67029730b42d228ef4b4` | CC-BY-SA-4.0 | Closest candidates: `c-review`, `modern-cpp`, and `testing-handbook-skills` (`address-sanitizer`, `libfuzzer`, `harness-writing`). Not imported: the share-alike licence is a poor fit next to this repository's MIT/Apache-2.0 files (the project licence at the time; AGPL-3.0-or-later since D-63), the material is split over several plugins, and none of it covers Rust<->C FFI or building through the `cc` crate. |
| https://github.com/anthropics/skills | `e4bb5d960d87126ff3b3a8af1a104b7db67560ba` | n/a | Contains no C/C++ skill. |

`skills/c-cpp-safety/SKILL.md` was written for this repository instead.

---

## 5. Lead review addendum (2026-11-28)

The importing agent read most files in full but only pattern-scanned some long reference files
(rust-skills `unsafe-checker/rules/*.md`, pattern/example files, `writing-skills` references).
The lead then ran an additional automated review over **all 136 imported files**:

(The import itself holds 131 files — 53 superpowers, 71 rust-skills, 7 pr-review-toolkit — plus
the three licence-file copies then kept under `.claude/`, removed by D-70.)

- network/exfiltration/exec patterns (curl, wget, fetch, webhooks, `/dev/tcp`, base64 decode,
  `eval`, `child_process`, shell-rc edits, `sudo`, silent global installs, piped installers):
  only benign hits — `writing-skills/render-graphs.js` calls the local Graphviz `dot` binary via
  `execFileSync`; `using-git-worktrees/SKILL.md` documents optional dependency installation in a
  new worktree (`pip install -r requirements.txt` etc.) — prose guidance, not auto-run;
  `fetch(...)` hits are Rust example code.
- URLs: only `agentskills.io` and `github.com` appear (documentation links).
- prompt-injection phrases and hidden/bidi Unicode characters: none found.
- hooks/settings files: none imported.
- The six agents and `commands/review-pr.md` contain no shell commands; `review-pr.md` declares
  `allowed-tools: Bash, Glob, Grep, Read, Task`.

<!-- REUSE-IgnoreStart -->

Derived-content provenance: `unsafe-checker/metadata.json` names
`Rust-Coding-Guidelines/rust-coding-guidelines-zh` as the rule source; that repository is
**MIT** licensed ("Copyright (c) 2021 Rust Coding Guidelines (Unofficial)"), compatible with
redistribution here.

<!-- REUSE-IgnoreEnd -->

Precedence: imported skills are guidance only. The root `CLAUDE.md` and `docs/DECISIONS.md` win
on conflicts (e.g. `rust-router` suggests `rust-version = "1.85"` and clippy pedantic for new
manifests; this project uses MSRV 1.95 (D-30) and the workspace lint set). The project `audit` skill is
the canonical audit entry point (`rust-router` mentions upstream `/audit` commands that were not
imported).

## Archived imports (not loaded)

To keep agent use within the project's limits (CLAUDE.md §5 "Agents": at most two agents, no
parallel review fan-out), these imports were moved out of the directories Claude Code loads; their
content is unchanged unless noted:

| Import | Archived at | Why |
|---|---|---|
| six `pr-review-toolkit` agents | `docs/review-agents/*.md` | the six-agent parallel review is not used (D-95) |
| `pr-review-toolkit` command `review-pr` | `docs/review-agents/commands/review-pr.md` | it launches those six agents |
| superpowers `dispatching-parallel-agents` | `docs/archived-skills/dispatching-parallel-agents/` | pushes parallel agent fan-out |
| superpowers `subagent-driven-development` | `docs/archived-skills/subagent-driven-development/` | one implementer plus reviewers per task |
| superpowers `requesting-code-review` | `docs/archived-skills/requesting-code-review/` | dispatches a code-reviewer subagent |

**Local modification:** `.claude/skills/executing-plans/SKILL.md` line 245 — the relative link to
`requesting-code-review/code-reviewer.md` now points to its archived location.
**Local modification:** `.claude/skills/brainstorming/SKILL.md` ("Builder check") and
`.claude/skills/brainstorming/builder-check-prompt.md` (first paragraph) — the builder check is
done by the main agent instead of a dispatched `general-purpose` sub-agent, which this repository
denies in `.claude/settings.json`. The other mentions of the archived skills in imported text are left as they are.

## Updating

To refresh a source: clone the new commit into an empty directory, re-run
the review above on the diff against the recorded commit, copy the files,
and update the commit SHA and file counts in this document. Do not execute
anything from the clone.
