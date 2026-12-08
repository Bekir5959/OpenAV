# CLAUDE.md — operating manual for Claude Code in this repository

## KESİN KURALLAR

Mandatory working rules. They come before every other section of this file, the skills and the
plans; where anything below or elsewhere disagrees, these rules win.

### Autonomy
- Work fully autonomously: do not ask questions and do not wait for approval. Where a decision is
  needed, choose the most reasonable option, record it with its rationale in `docs/DECISIONS.md`
  and continue.
- The only exception is irreversible actions: deleting data, deleting branches, force-pushing to
  `main`, deploying to production. Do not do them; skip them and note them in the report — still
  without asking.
- Fix MINOR audit findings too; if a fix is expensive, record the deferral in `docs/DECISIONS.md`
  and move on.

### Default: do it yourself
Handing work to a sub-agent means writing a brief, waiting and reading the result; that has a
cost. Do work you can do yourself in a few steps (reading files, grep, edits, running tests, short
research) YOURSELF. Keep the context small: never read whole CI or test logs, only filter the
error lines; read only the relevant part of a file; hand broad searches to `Explore`.

### Sub-agents
Only `Explore`, `researcher`, `fable-solver` and `fable-auditor` are used. At most two agents run
at a time. Agents do not start agents. Two Fable agents never run at the same time. No review
that runs several agents in parallel. `general-purpose` is denied (`.claude/settings.json`).
`fable-solver` and `fable-auditor` run with effort medium and at most 20 turns.

### Fixing failures (Fable workflow)
- When CI or a test fails, the main agent tries to fix it once. If the same failure comes back,
  do not try a second time: write `.claude/escalations/<date>-<topic>.md` (goal, error lines,
  what was tried and why it did not work, relevant files) and let `fable-solver` fix it.
- CRITICAL and IMPORTANT findings of an audit are not fixed by the main agent: all of them go in
  one brief to `fable-solver`, which fixes them and verifies until CI is green.
- Limits: at most two `fable-solver` calls per phase; audit fixes do not count against this and
  get one call per audit. When the limit is reached, record the problem in the handoff note and in
  `docs/DECISIONS.md` and move on to the next independent work; if none is left, write the status
  in the report and stop. Do not ask.

### Audit
Only after every third completed phase, at the end of the work (remaining phases fewer than three
go into the final audit) and for a phase the maintainer marks "audit now": call `fable-auditor`
with the commit before the first audited phase and the phases to audit (D-95). There is no audit
per phase. Record the last audited commit in the audit report under `docs/audits/` and in the
audit line of §5. Do not move to the next phase before the CRITICAL/IMPORTANT fixes are done.

### Task flow and handoff
- For every non-trivial task write a plan: numbered phases, each with its acceptance criterion and
  how it is tested. This repository's plans are `docs/PHASE*_PLAN.md` (`.claude/plan.md` only for
  work outside the phase plans). Keep the task list in line with it.
- A phase counts as done only when its acceptance criterion is met, the project's test/build/CI
  steps pass (§4, full `ci.yml` on Windows) and no TODO/stub/fake data is left. Commit at the end
  of every phase, following the commit rules (§7).
- When a phase is done, write a handoff note at the end of that phase's plan file (section
  "Handoff": work done, next work, open problems, last audited commit; no personal information,
  chat content or session links) and commit it, so that work can resume after an automatic
  context compaction. Then go on to the next phase without waiting. After a compaction, first read
  the latest handoff note (the plan file named under "Next" in the status paragraph of §1).

### Quality line
- Apply the smallest correct solution. No unrequested features, new dependencies or unnecessary
  layers. Do not touch unrelated code.
- Leave no half-done work: no placeholders, fake implementations, swallowed errors, deleted or
  skipped tests, or hard-coding to pass a test.
- Write down the assumptions you make.

Rust antivirus / EDR for Windows 10/11 x64 (hobby project, professional standards). Product name:
**OpenAV** (D-96); the crate prefix stays `av-` ("Kalkan" was a placeholder and is **not** the name).
Licence: **AGPL-3.0-or-later** with an AGPL v3 §7 additional permission (`LICENSE`,
`LICENSE-EXCEPTION`; D-63, D-70). Commits before the one titled
`License: relicense to AGPL-3.0-or-later` are MIT OR Apache-2.0 (no tag marks the boundary).

## 0. Language policy

- Everything is **English**: documentation, code comments, rustdoc, commit messages, PR text, and
  all communication with sub-agents. The single exception is the Turkish `## Lisans` section of
  `README.md`, which is fixed maintainer text (D-63); do not translate or reword it.
- Never lose existing code or documents: move/archive instead of deleting, and ask before any
  destructive change.

## 1. Read first

| Document | Role |
|---|---|
| `docs/DECISIONS.md` | **Authoritative decision log** — wins over everything else below |
| `docs/PROJECT_BRIEF.md` | Original project brief: goals, attack surface, roadmap (phases 0–12) |
| `docs/ARCHITECTURE.md` | Process model, crates, data flows, language map |
| `docs/THREAT_MODEL.md` | Threat model (T-01…T-176, proposals T-HD-*); update it for every new module |
| `docs/COVERAGE.md` | MITRE ATT&CK coverage map; update when detections change |
| `docs/RESEARCH.md` | Crate and platform research with sources |
| `docs/TESTING.md`, `docs/RULES.md` | Test strategy, rule-writing guide |
| `THIRD_PARTY.md` | All third-party components: crates, UnRAR (licence in `LICENSES/`), tooling, data, ideas — update when dependencies change |
| `CONTRIBUTING.md`, `REUSE.toml`, `LICENSES/` | DCO sign-off, SPDX headers, REUSE licence annotations and the only licence-text folder (D-63, D-70) |
| `.claude/THIRD_PARTY.md` | Imported skills/agents, their sources and licenses |
| `docs/audits/` | Audit reports produced by the `audit` skill (open findings to fix) |
| `docs/STANDARDS.md` | International standards alignment ("aligned, not certified") and claims we must never make |
| `docs/ML_REPORT.md`, `docs/ML_TRAINING.md` | Static ML: data, parameters and results of the committed models; how to retrain and test them on a local workstation |
| `docs/CRYPTO_POLICY.md`, `docs/PRIVACY.md` | Approved algorithms and key management; privacy/transparency statement |

**Status (2026-12-01):** Phase 1 (static CLI scanner) is implemented: `av-cli scan` with hash DB,
YARA-X, file type, archives (zip/7z/tar/gz/rar), PE analysis, name tricks, Authenticode and a
per-object JSON report; its System32 false-positive acceptance is met on the Windows CI runner
(21,527 files, 0 Malicious, 0 Suspicious, D-45). CI runs on GitHub-hosted runners
(Linux + Windows) when triggered manually; the first Windows runs build and lint the whole
workspace and all tests pass there (System32 calibration and Phase 4 acceptance are blocking steps).
Phase 2 (encrypted, handle-based, junction-safe quarantine: `av-fs` + `av-quarantine` +
`av-cli quarantine`) is implemented; its tests pass on the Windows CI runner.
Phase 3 (user-mode real-time protection: `av-rt` pipeline, `av-device` Windows sensors,
`av-cli watch`) is implemented; the acceptance test (new EICAR caught within seconds) passes on
Linux via inotify (~0.1 s); the Windows sensors (`ReadDirectoryChangesW`, USN, device arrival,
MotW) have unit tests passing on the Windows CI runner.
Phase 4 (behaviour engine: process tree, TOML rules B-0001…B-0006, scoring; own ETW sensor;
`av-cli behave`; `simulators/av-sim`) is implemented; its acceptance test (every simulator
detected on the Windows CI runner via real ETW) passes.
Phase 5 (AMSI provider: `av-amsi` in-process COM server with literal script rules S-0001…,
`av-cli amsi register|unregister|status`, plan `docs/PHASE5_PLAN.md`) is implemented; its
acceptance test (obfuscated PowerShell scanned deobfuscated) passes on the Windows CI runner,
also after the fixes for its independent audit (D-52, report `docs/audits/2026-11-29-phase5.md`).
Phase 6 (memory scanner: `av-memscan` region scan with YARA per region, memory heuristics and the
main-image code check, `av-cli memscan`, `av-sim mem-decrypt`, plan `docs/PHASE6_PLAN.md`) is
implemented; its acceptance test (payload decrypted in memory caught by YARA) passes on the
Windows CI runner and on Linux via the `/proc` development backend (audit fixes D-53, kernel guard
pages D-54, report `docs/audits/2026-11-29-phase6.md`).
Phase 1.5 (static depth, D-50, plan `docs/PHASE1_5_PLAN.md`, design `docs/PHASE1_5_DESIGN_CDE.md`)
is implemented with Windows CI green for every work package (WP A carving/padding D-55..D-58,
WP B dedup/evidence D-59..D-62, WP C reputation/signer lists D-64..D-66, WP D hash DB v2 D-72..D-74
and early exit D-84..D-87, WP E TLSH/icon pHash D-75..D-79); **Phase 1.5 is done**: its phase-end audit
findings are fixed (D-88..D-94) and Windows CI is green (run 27; report
`docs/audits/2026-11-29-phase1_5.md`). Since D-63 the project is licensed AGPL-3.0-or-later (with the `LICENSE-EXCEPTION`
§7 permission); UnRAR lives only in the separate permissive program `av-rar-worker` (D-80..D-83,
`docs/RAR_WORKER_PLAN.md`), whose Windows CI runs are green. The VIRUSKOV addendum is accepted (D-71).
Phase 6.5 (emulation, `docs/PHASE6_5_PLAN.md`, D-98/D-99) is **done**: the protocol `av-emu-proto`
(D-102, version 2 with a start address, D-117), the client `av-scan::emu` (D-103), the libmwemu
worker `av-emu-worker` (D-105..D-109, private DLL closure D-113), the engine stage `Emulation`
with `<emu-dump:0x…>` children (D-110..D-112), capability rules `av-scan::capa` over vendored
capa-rules with Info signals `CAPA-*` (D-114..D-116) and file-infector candidates with
`VIRUS-SELF-DECRYPT` (D-117..D-119); Windows CI acceptance runs 29, 31, 33 and 34.
Phase 7 (static ML, `docs/PHASE7_PLAN.md`): WP A (`av-ml::features`, the single
EMBER2024 feature v3 extractor with pefile semantics and a bit-exact vectorizer, golden parity
tests against thrember, deviations in `docs/PHASE7_FEATURES.md`, D-120..D-123; Windows CI run 35) and WP C
(`av-ml::model`/`av-ml::eval`: the size-capped `.oavm` model file with a hostile-input loader and
the iterative tree evaluator with the trainer's split semantics, D-124) and WP B (`av-train`:
streamed, de-duplicated EMBER2024 sampling, `perpetual` 2.5.0 main and monotone models in
`models/`, bit-exact export cross-check, report `docs/ML_REPORT.md`, D-125..D-128) and WP D
(engine stage `Ml` in `av-scan::ml`: both models compiled in, `ML-MALWARE-HIGH` (40, both models
agree) / `ML-MALWARE-MEDIUM` (15) with margin thresholds calibrated on the EMBER2024 test split by
`av-train calibrate`, System32 ML distribution in the calibration step, D-130..D-133) are
implemented; **Phase 7 is done** (Windows CI run 38: System32 0/0 with the models on, no object in
either ML band). Phases 6.5 and 7 were audited afterwards (report
`docs/audits/2026-12-01-phase6_5-7.md`, D-246..D-254; Windows CI run 68 green).
Phases 8 to 11 were developed in parallel lanes and are integrated on one tree (D-222). The
independent audit after them (D-95, base 585f9aa, report `docs/audits/2026-11-30-phase8-11.md`)
found 15 IMPORTANT issues, all fixed with the second reading's and Windows CI's follow-ups
(D-224..D-245); **Phases 8, 9 and 11 are done** (Windows CI run 64: all 9 jobs green).
Phase 8 (`docs/PHASE8_PLAN.md`, D-134..D-159, D-220, D-221) is implemented: behaviour rule pack 2
(B-0007…B-0012), ransomware protection in `av-ransom` (detection with the signal source `Ransom`,
backup cache, remediation journal, opt-in process response and WFP network block, rollback by
process tree, persistence baseline; `av-cli guard`), the recovery assistant (shadow copies, NTFS
undelete, family identification; `av-cli recover`) and user-mode boot-record protection (`av-boot`,
`av-cli boot`).
Phase 9 (`docs/PHASE9_PLAN.md`, D-160..D-179) is implemented: the tamper-evident log `av-tlog`,
signed updates with anti-rollback (`av-update`), ACL'd IPC with client verification (`av-ipc`), the
sandboxed parsing worker (`av-worker`, `av-sandbox`), the service with watchdog, default response,
real-time protection and user-mode self-protection (`av-service`), and the clients
(`av-cli service`, `av-cli tlog verify`, `av-agent`).
Phase 11 (`docs/PHASE11_PLAN.md`, D-180..D-189) is implemented: opt-in CAPE sandbox detonation
(`av-detonate`), the optional LLM analyst (`av-llm`), consent scopes and the hash-chained analysis
log (`av-remote`); `av-cli consent|detonate|analyze|analysis-log`.
Phase 10 (`docs/PHASE10_PLAN.md`, D-200..D-214): the user-mode parts (`av-driver-proto`,
`av-driver-client`, `av-cli driver`) and the build, lint, packaging and throw-away test signing of
the minifilter driver (`driver/`, CI job `driver`) are implemented. The CI job `driver-load`
(D-223) loads the test-signed driver on a disposable runner (test altitude 324570.7, D-232) and
passes §6 steps 1–4 and 7 (audit, enforce denial, fail-open, unload with a connected client,
clean uninstall; run 64). Phase 10 is **done except Driver Verifier** (a maintainer item in the
test-signing VM, D-268): §6 step 5 (handle protection with the installed service) and step 6 (one
hour with the installed service in enforce mode, CI job `driver-soak`) pass in full CI run
46780383452; the filter's service is `OpenAVFilter` (D-272).
Phase 9.5 (service integration, `docs/PHASE9_5_PLAN.md`, D-259..D-277) is **done**: the service
hosts the ransomware guard with the behaviour engine, the memory-scan feed and the driver
dispatcher, supervises its components and takes configuration changes over IPC (full CI run
46780383452, public repository; CI runs only there, D-271).
Phase 12 (UI, `docs/PHASE12_PLAN.md`, D-300..D-312): the native tray `av-tray` with
notifications and the elevated settings window, and the desktop app (`ui/`: Tauri 2 shell
`av-desktop` and `av-desktop-model`, one dark ink theme) over new service verbs (findings,
vault, on-demand scans, settings) is **done** (full CI run 46780726648).
The network sub-phase (`docs/NETWORK_PLAN.md`, D-400..D-408) is **done** (full CI run
46780978257): `av-net`, `av-cli net`, opt-in WFP containment, passive exposure checks.
The three lanes are integrated on the branch `integration` (D-278).
The final audit over Phases 9.5, 10, 12 and the network sub-phase is done (report
`docs/audits/2026-12-02-phase9_5-10-12-net.md`): its IMPORTANT findings A-1, A-2, A-4 and A-5 are
fixed (D-285..D-288), MINOR findings fixed or deferred (D-279), full CI of the integrated tree
46798703202. The two IMPORTANT findings left by the first fix call, A-3 (scan jobs belong to
their user) and A-6 (protected PIDs follow the set while connected), are fixed in a second,
maintainer-approved call (D-290, D-291). Build, install and end-user test guides for a real PC:
`docs/INSTALL.md`, `docs/END_USER_TESTS.md`, `tools/windows/*.ps1` (D-292). The private `main`
follows `integration` after green full CI runs (D-293). Since then on `integration`:
- CLI parity in the desktop app, Phase 12 WP F/F2 (D-313..D-324);
- the app's local CAPE VM row, WP F3 (D-325, D-326);
- the WSB sub-phase (`docs/WSB_PLAN.md`, D-420..D-432): Windows Sandbox detonation backend and the local CAPE VM scripts `tools/windows/cape-vm/` with automatic sizing;
- the deferred final-audit MINORs B-8..B-10, B-13..B-17 and B-19 (D-280, D-294..D-299, D-327).
The end-of-work audit over these (`docs/audits/2026-12-02-end-of-work.md`, D-282, D-283, D-328) has its IMPORTANT finding S-1 fixed (CAPE VM guest → host/internet blocked) and MINORs fixed except M-6 (deferred).
Phase 13 (`docs/PHASE13_PLAN.md`, D-433..D-478) is **done** (closing full CI run 47930153347 of commit c0cd775; after the end-of-work audit fixes full CI run 47992381482 of commit f916e42, `integration` and `main` fast-forwarded to it): rules import, installer and filter loading, block list of convicted images, the elevated-unknown rule, canaries by default, driver process/registry/frozen-process callbacks, the disk upper filter `openavdisk.sys` and the early-launch driver `openavelam.sys` with the anti-malware protected service; its three audits (WP 1–4, WP 5–7 and the closing fixes, `docs/audits/2026-12-08-phase13-close.md`) are fixed. Its reboot and Driver Verifier checks are maintainer VM items.
Next: the maintainer's end-user test on a real PC (`docs/END_USER_TESTS.md`), the manual Windows Sandbox test (`docs/WSB_PLAN.md` §6), the first real run of the CAPE VM scripts, and Driver Verifier (D-268). Maintainer protection goals are in
`docs/PLAN_ADDENDUM_PROTECTION.md` (D-100, D-101).

## 2. Language map

| Language | Where | What it does | How it is built |
|---|---|---|---|
| **Rust** (edition 2024, MSRV 1.95, toolchain pinned 1.97.0) | `crates/*`, `fuzz/` | All first-party code: engine, service, CLI, drivers later | Cargo workspace |
| **C++** (third-party only) | inside the `unrar_sys` crate (UnRAR 7.1, 83 `.cpp`/64 `.hpp`) | RAR decompression, only inside the separate MIT OR Apache-2.0 program `av-rar-worker` (D-63, D-80); `av-scan` reaches it over the `av-rar-proto` pipe protocol | `unrar_sys/build.rs` via the `cc` crate, warnings **disabled** upstream, static link |
| **C / assembly** (third-party only) | inside the `ring` crate (BoringSSL-derived; via `rustls` ← `ureq` ← `libmwemu`) | Linked only into the AGPL program `av-emu-worker`; dead code there (libmwemu's symbol-server download path, never enabled, D-106, D-107) | `ring/build.rs` via the `cc` crate (needs MSVC tools for the Windows target) |
| **Win32 C ABI** | `windows-sys` / `windows` crates | Raw FFI to OS APIs (Windows-only code paths) | Rust bindings, no C compiler |
| **C ABI exports** | `av-amsi` (cdylib) | COM entry points for the AMSI provider (hand-written vtables, D-48) | Cargo `cdylib` |
| **Rust (kernel mode)** | `driver/` (own Cargo workspace: `av-flt-sys`, `av-driver`, `av-disk`, `av-elam`, `av-driver-logic`) | Phase 10 minifilter: pre-execution decision at image-section creation, filter communication port, handle protection; Phase 13 disk upper filter `openavdisk.sys` guarding the first MiB of every disk (D-444) and early-launch driver `openavelam.sys` for the protected service (D-446); test-signing VM only | `cd driver && cargo build --release` on a Windows host with the WDK + LLVM (`windows-2022` CI job); `wdk-build` + bindgen over `fltKernel.h` at build time; `av-elam/build.rs` generates a Windows resource script (certificate hashes) and compiles it with the WDK's `rc.exe` |
| **HTML / CSS / JavaScript** (first-party) | `ui/av-desktop/web/` (Phase 12 WP E) | The desktop app's front end: draws the view models the Rust side computes; DOM only through `createElement`/`textContent`, strict CSP, no npm or framework (D-305) | Served by Tauri 2 from `ui/av-desktop` (own workspace `ui/`, Windows only); rules and checks in the `web-ui-safety` skill |
| YARA rule language | `rules/yara/` (Phase 1) | Detection rules compiled by yara-x | yara-x at run time |
| TOML / YAML / Markdown | config, `.github/workflows/`, docs; `rules/capa/` (third-party capa-rules YAML, Phase 6.5 WP D) | Build config, CI, documentation; capability rules (compiled into `av-scan` by `build.rs`, matched by `av-scan::capa`, D-114) | — |

Cross-language links today: **Rust → C++** only through `unrar_sys` (hand-written `extern "C"`
declarations, no bindgen), linked into `av-rar-worker` alone (`cargo tree -i unrar_sys`);
**Rust → C/asm** through `ring` (its own bindings), linked into `av-emu-worker` alone
(`cargo tree -i ring`). Deliberately pure-Rust replacements: `libbz2-rs-sys` (bzip2),
`miniz_oxide` (deflate), `lzma-rust2` (xz/LZMA). `yara-x` (pure Rust + wasmtime JIT) runs the YARA rules in `av-scan`.
**Rust → Windows kernel (C ABI)** through our own bindgen output over `fltKernel.h`
(`driver/av-flt-sys`, generated into `OUT_DIR`, never committed; `wdk-build` for the WDK
configuration and kernel linker arguments, D-200; test-signing VM only). Known upstream issue: `unrar_sys/build.rs` uses host `cfg!(windows)` instead of
`CARGO_CFG_TARGET_OS`, so Linux→Windows cross-builds of `av-rar-worker` link the wrong libraries.

When a new language or native component is added, update this table, `docs/ARCHITECTURE.md`,
the `audit` skill and add a matching language skill under `.claude/skills/`.

## 3. Architecture and modules

Layered detection: **no layer decides alone.** Every layer emits `av_core::Signal`s; `av_core::decide`
combines them into `Clean | Suspicious | Malicious` with recorded reasons. Untrusted data is parsed
only in the low-privilege worker (AppContainer + job object); file operations use handles and NT
paths, never re-resolved paths.

| Crate | Kind | Responsibility |
|---|---|---|
| `av-core` | lib | Signal, Verdict, `decide` (per-source caps, dedup by (source,id), decisive sources; sources `Ransom` cap 130, `Detonation` cap 60 and `Llm` cap 25 are never decisive), `Budget`/`BudgetReader`, `ScanStatus`, `Reputation`, `Entropy` (D-137), response policy `plan_response` (D-144), the one interpreter list `INTERPRETERS` / `is_interpreter` (D-234) |
| `av-scan` | lib | Hash DB (text + `AVHASHDB` v2), YARA-X, file type, bounded archive walk (zip/7z/tar/gz; rar through the `av-rar-worker` process, `EngineConfig::rar_worker`), PE analysis, overlay/slack/certificate carving and padding removal, identical objects scanned once, TLSH family list, icon pHash, cost-ordered stages with allow-only early exit, name tricks; `emu` client of the separate emulator worker (`emu::emulate`) and the emulation stage (`EngineConfig::emulation`, dumps as `<emu-dump:0x…>` children, D-110); `capa` capability rules (vendored capa-rules, `EngineConfig::capabilities`, `CAPA-*` Info signals, D-114); `pe::infector` file-infector candidates emulated from their address (`VIRUS-SELF-DECRYPT`, D-117..D-119); `ml` static ML stage (committed models compiled in, `EngineConfig::ml`, margins in `ObjectReport::ml`, `ML-MALWARE-HIGH`/`-MEDIUM`, D-130..D-132) |
| `av-sig` | lib | Authenticode: WinVerifyTrust + catalog (Windows), pure-Rust digest check, signer thumbprints and signer lists (`rules/signers/`) |
| `av-ml` / `av-train` | lib / bin | `features`: the single EMBER2024 v3 (thrember) extractor, pefile-semantics PE reader, bit-exact vectorizer (2,568 dims), golden parity tests (D-120..D-123); `model`: `.oavm` format + hostile-input loader, `eval`: iterative flat-array tree evaluator (D-124) / `av-train` (development tool, never shipped): stage-1 sampler, `perpetual` training of the main and monotone models, export, bit-exact cross-check, metrics (D-125..D-128), `calibrate` chooses the engine's margin thresholds on the test split (D-131) |
| `av-behavior` | lib | ETW consumer, process tree, ATT&CK-tagged rules, scoring |
| `av-memscan` | lib | Process memory scanning: bounded region reads + pluggable YARA matcher, memory heuristics, main-image code check; Windows backend, Linux `/proc` dev backend |
| `av-amsi` | cdylib + rlib | AMSI provider (COM) |
| `av-ransom` | lib | Ransomware protection (Phase 8): `detect` (`RANSOM-*` indicators), content samples and note patterns, opt-in canaries, backup cache, remediation journal, process response, WFP network block, rollback by process tree, persistence baseline, the `guard` pipeline (D-137..D-149); `recovery`: shadow copies, bounded NTFS undelete, family identification (D-150..D-153) |
| `av-boot` | lib | Boot-record protection (Phase 8 WP F): MBR/GPT/VBR parsers, read-only disk layer, bounded FAT reader for the ESP, HMAC-SHA256 baseline, check/diff, image-only restore, Secure Boot report (D-154..D-159) |
| `av-net` | lib | Network telemetry (network sub-phase, `docs/NETWORK_PLAN.md`, D-400..D-408): bounded TLS ClientHello parser with JA3/JA4 client fingerprints, DNS, link/IP/TCP/UDP decoding, streaming pcap/pcapng, flow reassembly, indicator lists (CIDR, domains, fingerprints), the network monitor (ETW), NDIS capture, passive exposure checks; signal source `Network` (cap 60, never decisive); opt-in containment through the WFP block of `av-ransom::netblock` |
| `av-quarantine` | lib | Encrypted, handle-based, junction-safe quarantine |
| `av-device` | lib | Windows sensors: USN journal, `ReadDirectoryChangesW`, device arrival, MotW parser, USB tricks |
| `av-rt` | lib | Real-time pipeline: debounce, bounded priority queue, verdict cache, rate limit, never-silent drops; inotify dev sensor |
| `av-update` | lib | Signed updates (Phase 9 WP B): canonical manifest, Ed25519 `verify_strict`, threshold keysets with rotation, anti-rollback state, atomic definition store with last-known-good (D-163..D-167) |
| `av-tlog` | lib | Tamper-evident event log (Phase 9 WP A): hash-chained, HMAC-SHA256 JSON Lines records with an anchor, sealed segments, offline verifier (D-161, D-162) |
| `av-worker` / `av-sandbox` | bin + lib / lib | Low-privilege parsing worker (`av-worker serve`: the whole engine, bytes in, bounded report out; `client::WorkerPool`) and its launcher (AppContainer, job object, handle list, mitigation policies on Windows; plain child elsewhere) (D-169, D-170) |
| `av-rar-proto` | lib (MIT OR Apache-2.0) | RAR worker pipe protocol: bounded frames, archive in, entries out (std only) |
| `av-emu-proto` | lib (MIT OR Apache-2.0) | Emulator worker pipe protocol: bounded frames, sample in (optional start address, D-117), facts out (events, API trace, dumps, final status; std only, D-102); checked by the licence-boundary test |
| `av-emu-worker` | bin + lib | Separate emulator program: libmwemu (`=1.0.2`) behind `av-emu-proto`, one emulation per process, stdio isolated, no network/host files, raw code everywhere and PE images on Windows with the host's own DLLs, W→X/self-modification/exception/unsupported facts, bounded dumps and API trace (D-105..D-109); `EngineConfig::emu_worker` |
| `av-rar-worker` | bin + lib (MIT OR Apache-2.0) | Separate RAR program: UnRAR (`unrar_sys`) + D-19/D-35 wrapper, own budget; no AGPL dependency (licence-boundary test); own fuzz workspace `crates/av-rar-worker/fuzz` |
| `av-fs` | lib | Safe file primitives (`OBJ_DONT_REPARSE`, file IDs, POSIX delete) |
| `av-ipc` | lib | ACL'd named-pipe IPC with client verification: bounded JSON frames, closed verb list, authorization table; Unix-socket development transport (D-168) |
| `av-service` / `av-agent` | bin + lib | Windows service (`ServiceCore`, SCM host, watchdog, integrity monitor, default response, real-time protection; D-171..D-177; IPC admission D-230, install-location check and program digest records D-231; since Phase 9.5 it hosts the ransomware guard with the behaviour engine, the memory-scan feed and the minifilter dispatcher under a component registry, and takes `set_config`, D-259..D-276) / per-session alarm relay (D-179); `av-tray` (Phase 12): native Win32 tray, notifications and the elevated settings window over `set_config` (D-301..D-303) |
| `av-desktop` / `av-desktop-model` | bin / lib (own workspace `ui/`) | The desktop app (Phase 12 WP E, D-305..D-310): Tauri 2 shell with the main window, tray popup and detection alert, an unprivileged agent-role IPC client; the elevated `av-cli` for administrator actions / platform-independent view models, formats, the decision line and the AV mark with the icons drawn from it |
| `av-cli` | bin + lib | Command-line scanner (`scan`, `watch`, `quarantine`, `behave`, `amsi`, `memscan`, `rules check`, `hashdb`, `icon-hash`, `guard`, `recover`, `boot`, `service`, `tlog verify`, `consent`, `detonate`, `analyze`, `analysis-log`, `driver`, `net`, `version`), JSON Lines report |
| `av-remote` | lib | Remote-analysis plumbing (Phase 11 WP A): endpoint validation, bounded HTTP transports (first-party HTTP/1.1, WinHTTP on Windows), secrets, consent scopes, hash-chained analysis log (D-180..D-183) |
| `av-detonate` | lib | CAPE REST client (Phase 11 WP B): hash lookup first, upload with consent, bounded report subset, `Detonation` signals; CAPE itself stays a separate service (D-184, D-185) |
| `av-llm` | lib | Optional LLM analyst (Phase 11 WP C): minimised evidence, nonce-fenced prompt, strict vote parser — a single `Llm` vote that can only raise suspicion (D-186..D-188) |
| `av-driver-proto` | lib (`no_std`) | Driver ↔ service messages for the port `\OpenAvPort`: fixed layout, versioned, no allocation, no `unsafe`; compiled into the driver and the user-mode client (D-205, D-210) |
| `av-driver-client` | lib | Minifilter port client: `Port` trait, Windows `CommPort`, scripted `MockPort`, `Dispatcher` (exactly one reply per request below the driver's timeout, fail open), controls; never loads a driver (D-211, D-212) |
| `av-testkit` | lib (test-only) | EICAR generator, in-memory archive builders, synthetic Authenticode images, disk and NTFS images, loopback mock HTTP server; never shipped |

Other directories: `fuzz/` (cargo-fuzz targets, separate workspace), `rules/`, `models/` (trained static ML models, `.oavm`), `simulators/`
(harmless test simulators), `driver/` (Phase 10 minifilter, its own Cargo workspace with its own
lock file, `deny.toml` and audit exceptions: `av-flt-sys` raw WDK bindings, `av-driver` kernel
image, `av-disk` disk upper filter (D-444), `av-elam` early-launch driver (D-446), `av-driver-logic` host-tested decisions; `openav.inf`, `openavdisk.inf`, `openavelam.inf`; `vm/` scripts for the test-signing
VM, D-200..D-208), `docs/`, `.claude/`.

## 4. Build and test commands

### Rust (required before every commit)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --workspace --all-targets --target x86_64-pc-windows-msvc --exclude av-rar-worker --exclude av-emu-worker  # Windows type-check (D-83, D-105: UnRAR C++ and ring need MSVC tools)
cargo +1.95 check --workspace --all-targets                             # MSRV (D-30)
cargo deny check                                                        # licenses, bans, advisories, sources
cargo audit --deny warnings                                             # RustSec advisories (also: -f fuzz/Cargo.lock); ignores in .cargo/audit.toml
cargo tree -i unrar_sys                                                 # only av-rar-worker (D-80)
cargo test -p av-rar-worker --test licence_boundary                     # RAR worker licence boundary (also a CI step)
cargo test -p av-emu-worker --test libmwemu_guard                       # libmwemu pin + D-105 (b) tempdir guard (part of cargo test)
cargo deny --manifest-path crates/av-rar-worker/fuzz/Cargo.toml --config fuzz/deny.toml check
cargo +nightly fuzz build                                               # all fuzz targets compile
cargo +nightly fuzz build --fuzz-dir crates/av-rar-worker/fuzz          # the worker's own (permissive) fuzz workspace
cargo +nightly fuzz run <target> -- -max_total_time=60                  # targets: cargo fuzz list
(cd driver && cargo test -p av-driver-logic)                            # driver decisions on the host; the kernel crates build only on Windows with the WDK (D-200)
cargo deny --manifest-path driver/Cargo.toml --config driver/deny.toml check
(cd driver && cargo audit --deny warnings)                              # exceptions in driver/.cargo/audit.toml
cargo test --manifest-path ui/Cargo.toml -p av-desktop-model            # desktop app view models + web-source guard (Linux and Windows)
cargo clippy --manifest-path ui/Cargo.toml --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings  # the Tauri shell (Windows only)
cargo deny --manifest-path ui/Cargo.toml --config ui/deny.toml check
(cd ui && cargo audit --deny warnings)                                  # exceptions in ui/.cargo/audit.toml
```

`cargo test --workspace` builds the `av-rar-worker` program; the RAR tests of `av-scan` and
`av-cli` run it from `target/<profile>/` (`av_testkit::rar_worker_program`) and fail if it is
missing (D-83). The same holds for `av-emu-worker` (`av_testkit::emu::emu_worker_program`; its own
integration tests use the program Cargo builds for them, D-109).

Notes: `.cargo/config.toml` sets `RUSTC_BOOTSTRAP=perpetual` (only the development-only trainer crate `perpetual` may use its unused nightly feature gate, D-125; do not widen it) and links the MSVC CRT statically — never set `RUSTFLAGS` for Windows
builds (it would override that; Linux-only sanitizer runs may set it). Release builds must stay on the x86-64-v1 baseline (no `target-cpu=native`; release
binaries must run on older CPUs without SSSE3/SSE4.1/AVX).

### C / C++

There is **no first-party C/C++ yet**. When some is added:

```sh
# compile flags (cc crate: .warnings(true).extra_warnings(true).flag("-Werror") for first-party code)
-Wall -Wextra -Werror
clang-tidy <files> -- <flags>                 # must be clean (checks: bugprone-*, cert-*, clang-analyzer-*, performance-*)
cppcheck --enable=warning,style,performance,portability --error-exitcode=1 --inline-suppr <dirs>
# tests under sanitizers
CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" CXXFLAGS="$CFLAGS -fno-sanitize=vptr" \
RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --target x86_64-unknown-linux-gnu
# fuzzing: libFuzzer (clang -fsanitize=fuzzer,address)
```

Vendored third-party C++ (UnRAR inside `unrar_sys`) is exempt from the warnings policy (we do not
patch upstream) but is audited informationally with cppcheck by the `audit` skill and must only run
inside the separate `av-rar-worker` process with the D-19 limits (sandboxed under the service,
Phase 9).

### Other languages and files

| Kind | Formatter / linter | Test |
|---|---|---|
| YARA rules | `av-cli rules check rules/` (Phase 1); every rule needs `id` and `confidence` meta | positive + negative test per rule |
| GitHub Actions YAML | `actionlint` (if installed) | — |
| TOML | `taplo fmt --check` (if installed) | — |
| Markdown | `markdownlint` (if installed) | — |

## 5. Non-negotiable rules

**Rust**
- `cargo fmt`, `cargo clippy -- -D warnings` and `cargo test` must pass on every commit.
- Every `unsafe` block has a `// SAFETY:` comment explaining why it is sound (enforced by the
  `clippy::undocumented_unsafe_blocks` lint). Keep unsafe blocks minimal, one operation each.
- No `unwrap`/`expect`/`panic!`/`todo!`/`unreachable!` in non-test code (workspace lints).
  Crates that parse untrusted input also deny `clippy::indexing_slicing`; use `get`, checked or
  saturating arithmetic.

**Test integrity**
- A failing test is fixed by fixing the code, **never by weakening the test**: do not delete or
  `#[ignore]` it, loosen or remove assertions, shrink inputs, raise timeouts/limits, widen
  allowlists, add `continue-on-error` or skip it on a platform to get green.
- A test expectation may change only when the behaviour change is intentional and documented: the
  commit message names the test, says why the old expectation is wrong, and the new assertion is at
  least as strict (it checks the new behaviour, not nothing). Every such change is called out in
  the next audit report.
- Known, documented exceptions only: `#[ignore]`d tests that need external fixtures or
  Windows/admin rights (each says why in its attribute message). No CI step may use
  `continue-on-error` (the System32 calibration step is blocking since D-45).

**C / C++**
- `-Wall -Wextra` always on (first-party: `-Werror`); clang-tidy and cppcheck clean; tests run under
  AddressSanitizer and UndefinedBehaviorSanitizer.

**FFI boundaries (Rust ↔ C/C++/Win32/COM)**
- Always check: **ownership** (who allocates, who frees, with which allocator), **null pointers**,
  **buffer sizes** (pass lengths explicitly, never trust a NUL terminator from untrusted data),
  **error returns** (every return code/HRESULT is checked and mapped to a Rust error).
- Panics must never unwind across FFI: wrap exported functions and callbacks in `catch_unwind`.
- Callbacks from C must be able to abort work (e.g. budget exhausted) — see D-19 for UnRAR.

**Other languages**: use that language's standard formatter, linter and test tools.

<!-- REUSE-IgnoreStart -->

**Licensing** (D-63)
- Every new first-party file starts with an SPDX header in its comment syntax (after a `#!` line,
  if any), e.g. for Rust:
  `// SPDX-License-Identifier: AGPL-3.0-or-later` and
  `// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>`.
  Files without comment syntax go into `REUSE.toml`. Third-party files (`.claude/` imports,
  `LICENSES/`) keep their own licence and never get the project header. Licence texts live only
  in `LICENSES/` (plus the root `LICENSE` and `LICENSE-EXCEPTION`; D-70): never add a second
  licence folder. `reuse lint` must pass.
- Commits from outside contributors follow the DCO (`Signed-off-by:`, `git commit -s`;
  `CONTRIBUTING.md`); there is no CLA. The project's own commits (including those made by its
  agents) need no `Signed-off-by:` line; they carry the `Co-Authored-By:` trailer from §7 instead.
- Dependencies stay free of GPL/AGPL/LGPL (D-04, `cargo deny check`); our own AGPL licence does
  not change that.
- The RAR worker and RAR protocol crates (`av-rar-worker`, `av-rar-proto`, D-80,
  `docs/RAR_WORKER_PLAN.md`) stay `MIT OR Apache-2.0` and must never depend (not even as a
  dev-dependency) on `av-core`, `av-scan` or any other AGPL crate (enforced by
  `crates/av-rar-worker/tests/licence_boundary.rs` and a CI step); their files carry
  `MIT OR Apache-2.0` SPDX headers. No AGPL crate may depend on `unrar_sys` or `av-rar-worker`.
- Any web/network-facing UI shows the licence and a link to the corresponding source (AGPL §13).

<!-- REUSE-IgnoreEnd -->

**Malware safety**
- **Never** add a real malware sample to the repository. Tests use the EICAR test string, assembled
  at run time by `av_testkit::eicar()` (never stored in one piece), and harmless simulators.
- Sample/test files are **never executed**. Simulators require `--i-am-in-a-vm` and a test directory.
- `/samples` and `/data` are git-ignored; never commit datasets.

**Untrusted input**
- Every piece of code that parses files or external data treats its input as hostile, enforces
  size/depth/time budgets (`av_core::Budget`), and **must have a fuzz target**
  (Rust: `cargo-fuzz` in `fuzz/`; C/C++: libFuzzer). A new parser without a fuzz target is incomplete.

**Project process** (from the brief)
- Plan first, then code; respect phase order and acceptance criteria (`docs/PROJECT_BRIEF.md` §8).
  A phase plan written ahead of time is only a draft: immediately before the phase starts it is
  re-read and refreshed against the current code, decisions and research, and updated where it no
  longer fits.
- **Ask the maintainer before**: anything kernel-driver related, changing system settings, installing
  services, or deleting files outside the repo/scratch space.
- For every module answer the four threat-model questions (bypass / weaponize / failure / blind spot)
  in `docs/THREAT_MODEL.md` and update `docs/COVERAGE.md`.
- Passive mode first (detect and report; do not fight Windows Defender).
- Privacy: no file or content leaves the machine (cloud/LLM) without explicit consent.
- Record decisions in `docs/DECISIONS.md` (append; never rewrite history).
- **Audit schedule (D-95):** an independent audit runs **after every third completed phase and at
  the end of the work** (remaining phases fewer than three go into the final audit), and
  **immediately** for any phase the maintainer explicitly marks "audit now". Each audit covers all
  phases (and their work packages) since the previous audit: the `audit` skill plus one read-only
  review on a different model than the one that wrote the code (the `fable-auditor` agent,
  currently Fable), scoped to `git diff <base>..HEAD` where `<base>` is the commit before the first
  audited phase, including the test-integrity check. CRITICAL/IMPORTANT findings are fixed before
  the next phase starts, the Windows CI acceptance passes, the result is written to
  `docs/audits/`, and the last audited commit is recorded there. Every phase still meets its own
  acceptance criterion and Windows CI before it counts as done. The old six-agent parallel review
  is not used. The review model may also be used for research and planning. No phase is shortened
  or skipped to save time. Last audit: Phases 8–11 and the implemented parts of Phase 10 on the
  integrated tree (`docs/audits/2026-11-30-phase8-11.md`, diff 585f9aa..b6415e3, last audited
  commit 41eaaae), and Phases 6.5 and 7 (`docs/audits/2026-12-01-phase6_5-7.md`, diff
  301cee4..585f9aa, last audited commit 183b58f), and the final audit of Phases 9.5, 10, 12 and the
  network sub-phase (`docs/audits/2026-12-02-phase9_5-10-12-net.md`, diff 41eaaae..7f38e3c, last
  audited commit 7f38e3c; A-3 and A-6 fixed afterwards, D-290, D-291), and the end-of-work audit
  of the release preparation, Phase 12 WP F–F3, the WSB sub-phase and the deferred MINORs
  (`docs/audits/2026-12-02-end-of-work.md`, diff 7f38e3c..3f46e4f, last audited commit 3f46e4f;
  fixes D-282, D-283, D-328), and Phase 13 WP 1, 9, 2, 3 and 4
  (`docs/audits/2026-12-04-phase13-wp1-4.md`, diff 3f46e4f..970ea28, last audited commit 970ea28;
  fixes D-442, D-443, D-445), and Phase 13 WP 5, 6 and 7 (`docs/audits/2026-12-05-phase13-wp5-7.md`, diff 970ea28..0de3789, last audited commit 0de3789; fixes D-449..D-453), and the Phase 13 closing fixes at the end of the work (`docs/audits/2026-12-08-phase13-close.md`, diff 0de3789..ddca94c, last audited commit ddca94c; fixes D-475, D-476).
- **Agents and escalation:** see "KESİN KURALLAR" at the top of this file. The scheduled review uses the
  `fable-auditor` agent (`.claude/agents/`, see the `audit` skill); the project's agent
  definitions and `.claude/settings.json` (model, agent limits) are versioned.

## 6. Claude Code setup in this repo

- `.claude/skills/` — project skills `audit` (full multi-language audit + one diff-scoped independent review) and `docs`
  (keeps README, ARCHITECTURE and in-code docs current), plus imported skills (superpowers
  workflow skills, selected Rust skills, C/C++ safety). See `.claude/THIRD_PARTY.md`.
- `.claude/agents/` — the project's four agents (`Explore`, `researcher`, `fable-solver`,
  `fable-auditor`) with restrictive descriptions; `.claude/settings.json` sets the model and agent
  limits. The six imported `pr-review-toolkit` agents are archived in `docs/review-agents/`
  (not loaded; reference only), together with the `review-pr` command
  and the superpowers skills that drive parallel agents (`docs/archived-skills/`).
- Run `/audit` before opening a PR; run `/docs` after changing public APIs or architecture.

## 7. Git

- **This repository is public.** Never put personal information about contributors (names in
  prose, contact details, hardware, location, habits), conversation content, instructions given
  in chat, or session links into any file, code comment, commit message or PR text. Describe
  decisions as project decisions. Never add files, images or screenshots shared in chat to the
  repository.
- CI has two tiers (D-266). **Quick CI** (`.github/workflows/quick.yml`) runs on every push:
  fmt, clippy, the workspace tests on Linux, a Windows build with clippy. **Full CI**
  (`.github/workflows/ci.yml`: every job, long tests, acceptance steps, driver load) runs by
  `workflow_dispatch` or a pushed `ci-full-*` tag — at phase closure and before every merge, in the public repository only (D-271). A
  phase closes, and a branch merges, only on a green full run of that exact tree. Do not start
  the full CI for documentation or other trivial commits; while it runs, work on something else.
- `.github/workflows/focus.yml` (manual) re-runs only selected Windows builds, package tests and
  `#[ignored]` acceptance tests on a branch, to iterate on a CI failure without the full ~50-minute
  `ci.yml`. A focused run is **never** an acceptance result: before a phase counts as done or a
  branch is merged, a full `ci.yml` run on that exact tree must be green.

- Work on feature branches; never push to a branch you were not asked to use.
- Commit messages and PR descriptions in English. A phase commit's subject starts with the phase in
  English, e.g. `Phase 9.5 (WP A): ...` or `Phase 8-11 (audit): ...` (earlier commits used the
  Turkish word "faz"; they stay as they are). Do not commit secrets, datasets or samples.
- Every commit message ends with the trailer
  `Co-Authored-By: Bekir <195922150+Bekir5959@users.noreply.github.com>`. Do **not** add `Claude-Session:` links to commit messages.
