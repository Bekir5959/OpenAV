# Phase 4 Plan — Behaviour engine (ETW, process tree, rules, scoring)

> Acceptance criterion (`docs/PROJECT_BRIEF.md` §8): **all simulators are detected.** Passive mode
> (D-41 style): detect and report; process termination exists but runs only with explicit
> configuration and never in the default mode. Constraints: D-14 (no ETW Threat-Intelligence
> provider, no PPL/ELAM), Rust only, x86-64-v1, Windows 10 22H2+.

## 1. Scope

| In | Out (later) |
|---|---|
| Normalized event contract `av_behavior::event` (process start/stop, image load, file create/write/rename/delete, registry create/set/delete, network connect, DNS query, `Lost`) | Memory-write / thread-context events (need ETW-TI → D-14); covered by Phase 6 memory scanning |
| Process tree: bounded, PID-reuse safe (`ProcessKey` = pid + start time), ancestry queries, snapshot of already-running processes at start | Cross-session agent (`av-agent`, HID timing) |
| Rule engine over TOML rules in `rules/behavior/`: named conditions, `all` / `any` / `at_least(n)`, time windows, process scope (self / parent / ancestor / child / descendant), bounded per-process state | Rule hot-reload from signed updates (Phase 9) |
| Per-process risk score (sum of rule scores, capped per rule, decaying), producing `av_core::Signal`s with source `Behavior` | ML on behaviour |
| Windows ETW real-time consumer (own thin consumer over `windows-sys` + TDH; providers below), lost-event accounting | Kernel callbacks / minifilter (Phase 10) |
| `av-cli behave` (foreground, needs admin): live alerts as JSON Lines / human output; optional `--terminate` (off by default) | Windows service hosting (Phase 9) |
| Harmless simulators in `simulators/` (`--i-am-in-a-vm`, test directory only, `--undo`) and one positive + one negative test per rule | Real malware (never) |

ETW providers (no PPL needed; admin required for a real-time session):
`Microsoft-Windows-Kernel-Process` (process start/stop, image load), `Microsoft-Windows-Kernel-File`
(create/write/rename/delete), `Microsoft-Windows-Kernel-Registry`, `Microsoft-Windows-Kernel-Network`
(TCP/UDP connect), `Microsoft-Windows-DNS-Client` (queries). Exact event ids/fields are taken from
the manifests via TDH at run time, not hard-coded layouts.

## 2. Design

- **Contract first** (`crates/av-behavior/src/event.rs`, done): plain serializable data, strings
  verbatim and untrusted, time in FILETIME ticks, `Lost` events instead of silent gaps.
- **Process tree**: map `ProcessKey → node {image, command line, parent, start, exit, flags}`;
  bounded (oldest exited nodes evicted first, counted); events for unknown processes create a
  placeholder node marked incomplete; a `ProcessStart` whose parent is unknown links to a
  placeholder; PID reuse is impossible to confuse because the key includes the start time.
- **Rules** (`rules/behavior/*.toml`, schema in `docs/RULES.md` §2, finalized in this phase):
  - mandatory `id`, `name`, `attack` (non-empty), `false_positives` (may be "none known"),
    `severity`, `score`, `tests.positive`, `tests.negative`;
  - one or more named `conditions`, each an event pattern (event kind + field matchers:
    exact / any-of / suffix / contains / glob, case-insensitive for paths and names) with a
    process scope relative to the rule's subject process;
  - `logic`: `all` (in any order within `window`), `sequence` (in order), `any`, `at_least(n)`;
  - per-rule, per-process partial-match state is bounded (count and time window); evictions are
    counted and reported, never silent;
  - **trusted processes stay monitored** (P-HD-6): no static, signature or reputation verdict
    disables behaviour rules; an allow-list may only lower a named rule's score for a named image.
- **Scoring and verdict**: each rule hit emits a `Signal` (source `Behavior`, the rule's score,
  ATT&CK tags, reason with the matched events); per-process score = capped sum within a sliding
  window; `av_core::decide` turns it into Clean / Suspicious / Malicious exactly like file scans.
- **Response**: passive by default (alert). `--terminate` (explicit flag) terminates the subject
  process of a Malicious verdict via a handle opened by pid + start-time check (never a re-used
  pid); never terminates protected/system processes (list), and every action is logged.
- **ETW consumer** (`av_behavior::win`, `cfg(windows)`): one real-time session with a
  product-unique name (stops a stale session with the same name first), bounded buffers,
  `EventRecordCallback` wrapped in `catch_unwind`, TDH property extraction with explicit size
  checks into the contract types, events lost (buffer `EventsLost`, callback errors) → `Lost`.
  The user-data decoder is platform-neutral where possible and fuzzed.
- **Never silent** (as in Phase 3): every drop/eviction/loss is a counter in the summary and makes
  `av-cli behave --for-secs` exit 3 if nothing worse was found.

## 3. Threat-model questions (to be written into THREAT_MODEL.md)

Evasion: actions split across processes or time (windows, ancestry scope), parent-PID spoofing
(`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` — record the creator thread's process when ETW gives it),
renamed/copied LOLBins (match on original file name from version info where available, not only the
image name), command-line obfuscation (normalize quotes/carets/case; argument spoofing via PEB
rewrite after start is invisible to start events), ETW session tampering (another admin stopping
our session or patching `EtwEventWrite` in user mode — detect session loss → `Lost`). Weaponization:
event floods to evict partial matches or exhaust memory (bounded state, counters), crafted strings
in command lines/paths (bounded, escaped in output), `--terminate` abused against legitimate
processes (off by default, pid+start-time check, never system processes). Failure: false positives
from admin tools, installers, developer workflows (`false_positives` field, negative tests, passive
default); lost events. Blind spots: no ETW-TI (memory writes, APC injection), kernel-mode actors,
processes in other sessions without admin, activity before the sensor starts (snapshot only).

## 4. Tests and acceptance

- Platform-neutral unit tests with synthetic event streams: tree (PID reuse, unknown parents,
  eviction), every logic operator, windows, scopes, state bounds, scoring/decay, rule schema
  validation (missing `attack`/tests rejected).
- Fuzz targets: behaviour rule parser (`behavior_rules_parse`), ETW user-data decoder
  (`etw_decode`).
- Simulators (harmless, `--i-am-in-a-vm`, test directory only, `--undo`): office-like parent
  spawning a script host (a renamed copy of the simulator), `vssadmin list shadows`, a reversible
  HKCU Run-key write, a burst of file renames with a new extension in the test directory
  (ransomware-like), an encoded PowerShell command that only echoes. Each rule: one positive and
  one negative test.
- Windows CI: GitHub `windows-latest` runners are administrators, so the real ETW session can run
  there: a CI test starts `av-cli behave`, runs each simulator, and requires every expected rule
  id in the output (acceptance criterion) and no alert for the negative cases.

## 5. Work split

1. **Engine** (platform-neutral): process tree, rule schema + engine, scoring, signals, rule-pack
   validation in `av-cli rules check`, initial rule pack, fuzz target for the rule parser.
2. **Windows sensor + CLI**: ETW consumer, TDH decoding into the contract, `av-cli behave`,
   simulators, the Windows CI acceptance test, fuzz target for the decoder.
3. **Integration, docs (THREAT_MODEL, COVERAGE, ARCHITECTURE, DECISIONS, RULES.md), audit.**
