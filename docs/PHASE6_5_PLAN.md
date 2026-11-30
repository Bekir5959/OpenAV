# Phase 6.5 Plan — Emulation (unpacking and write→execute detection)

> Approved as a sub-phase in D-50 (items H-12, H-13, H-14 of `docs/PLAN_ADDENDUM_HYDRADRAGON.md`);
> engine: `libmwemu` (D-98, D-99). Acceptance (addendum H-12/H-14): a packed harmless test program is
> unpacked by emulation and the unpacked image is rescanned; a synthetic write→execute stub that
> builds EICAR in memory is detected at `x.exe / <emu-dump:0x…>`; a missing or failing emulator
> worker gives `Partial` ("emulation unavailable"), never Clean. Passive: emulation only produces
> signals and dumps for scanning; it never executes anything on the host.
>
> **Status (2026-11-30): Phase 6.5 is done.** Windows CI acceptance: WP B run 29 (PE emulation
> with the host DLLs, stdio isolation), WP C run 31 (real-worker EICAR dump, UPX case:
> `EMU-UNPACKED-CLEAN`, packer points capped; System32 0/0 with 0 files emulated), WP D run 33
> (pinned rule counts on the Windows checkout; System32 0/0 with 29 distinct `CAPA-*` matches,
> 1,587 in total — e.g. anti-VM and analysis-tool strings in clean OS files, which confirms the
> Info-only policy of D-114), WP E run 34 (real-worker infected hosts; System32 0/0 with no infector candidate — four very large
> binaries only report the 16 MiB disassembly cut). Open items:
> two very large System32 binaries hit the capa string limit (`Partial`); libmwemu stops at some
> APIs (e.g. `RtlFlsGetValue2`), which keeps such runs `Partial` (D-111 (b)). Details per WP:
>
> WP A is implemented (`av-emu-proto`, D-102; fuzz target
> `emu_proto_decode`). WP B is implemented: part 1, the scanner-side client `av-scan::emu`
> (launch, watchdog, double enforcement, never-silent `Partial`; D-103); part 2, the
> `av-emu-worker` program with libmwemu `=1.0.2` (admitted by D-105 with two documented
> exceptions; D-106), stdio isolation, the `winver`/no-download pin, raw code on every host and PE
> images on Windows with the host DLLs, W→X tracking with dumps, budgets, the D-105 (b) guard test,
> the testkit write→execute stubs, `EngineConfig::emu_worker` (D-107..D-109) and the
> `emu_worker_run` fuzz target. Its acceptance (testkit stub → W→X event + EICAR dump through the
> real worker and client) passes on Linux; the Windows PE tests (x64 and x86 with the host DLLs,
> through the worker process) and the stdio isolation test pass on the Windows CI runner (run 29;
> the DLL closure of D-113 since run 31).
> WP C is implemented (D-110..D-112): the engine stage `Emulation` (gated on whole PE/MZ objects
> with a packing indication and `Unknown` reputation, ≤ 4 per file, skipped by the H-1 gate),
> `<emu-dump:0x…>` children scanned by the full pipeline and never emulated again,
> `SignalSource::Emulation` (cap 10), `EMU-WX-EXEC` (Info), `EMU-UNPACKED-CLEAN`, `Partial` for every
> candidate that cannot be emulated, dedup and fuzz coverage; its Linux tests pass with a fake
> worker, the real-worker acceptance and the UPX case pass on the Windows CI runner (run 31). `VIRUS-SELF-DECRYPT` moves to WP E (D-111 (d)). WP D is implemented (D-114..D-116):
> capa-rules vendored unmodified at commit `ffd03fc` under `rules/capa/` (663 rules), the bounded
> matcher `av-scan::capa` (own YAML tree over `saphyr-parser` events, capa 10.0.0 semantics, an
> exactness analysis: 273 rules matched — file scope 118, call 80, span of calls 75 — and 390
> listed with their first reason, pinned by a test and printed by `av-cli rules check`), the engine
> stage `Capabilities` (skippable by the H-1 gate) with `Info` signals `CAPA-*` of the new source
> `Capability` (cap 20), fuzz targets `capa_rules_parse` and `capa_match`; its Linux tests pass
> (the trace acceptance through the fake worker), the System32 calibration passes on the Windows CI
> runner (run 33). WP E is implemented (D-117..D-119): the protocol's optional start
> address (`Request::start_rva`, protocol version 2) validated by the worker against the image
> and its sections, the file-infector candidate finder `av-scan::pe::infector` (entry point in
> the last section or a host `call`/`jmp rel32` into it found by a bounded `iced-x86` linear
> sweep, unpacked-looking host, `Unknown` reputation; ≤ 4 candidates, ≤ 16 MiB of code), candidate
> runs with `EmulationConfig::infector_limits` (5,000,000 instructions, 2,000 ms) under the
> per-file cap, `VIRUS-SELF-DECRYPT` (Suspicious, 40; the `Emulation` cap rises to 40), the
> testkit "infected" hosts (entry point and EPO, PE32 and PE32+) instead of an executable
> simulator, and the fuzz target `infector_candidates`; its Linux tests pass with the fake worker
> and the real worker on raw code, the real-worker acceptance on PE hosts and the System32
> calibration (which now prints the infector candidates) pass on the Windows CI runner (run 34). The JSON frame
> encoding of WP A is dropped (D-102 (e)).

## 1. Engines (D-98, supersedes the engine part of D-97)

One backend behind a permissive protocol (`av-emu-proto`, MIT OR Apache-2.0), in its own process:

**`libmwemu`** (crate `libmwemu` 1.0.2, Apache-2.0, MSRV 1.95, pure Rust on
`iced-x86`/`goblin`), run inside the AGPL program `av-emu-worker`. Constraints that make it fit the
project rules (from the 1.0.2 source, 2026-11-29):
- **No network, ever:** its only network code (`emu/winver.rs`, `ureq` + TLS, Microsoft symbol
  server) is reached only through `cfg.winver` / `set_maps_from_winver` / missing DLLs. The worker
  never sets `winver`, never calls those APIs, pre-checks that every DLL it needs exists and stops
  with `Partial` otherwise; a test pins `winver == None`; under the service the worker has no
  network capability (Phase 9 AppContainer). `ureq`/`rustls`/`ring` stay in the dependency tree as
  dead code (`ring` needs the MSVC toolchain the Windows CI already has). *Refreshed:* the
  assumption that cargo-deny would pass this path did not hold (D-104); libmwemu is admitted with
  the exceptions of D-105 (D-106).
- **No shipped Windows DLLs:** `maps_folder` points at the host's own `System32` (x64) /
  `SysWOW64` (x86), which libmwemu only reads (*refreshed*, D-107 (d): the crate's only bundled
  data, `apiset_w11.zlib`, is compiled in; NLS files come from the host folder; `loader.exe` is
  needed only for Windows-mode shellcode, which the worker does not use). Nothing Microsoft-owned is redistributed. On Linux development
  machines only raw-code emulation (`load_code`) runs; PE emulation tests run on the Windows CI.
- **Silent:** libmwemu still has a few unconditional `println!`/`eprintln!`; the worker keeps the
  protocol on a duplicated handle and redirects its own stdout/stderr to the null device before
  emulating, so stray output can neither leak nor corrupt frames.
- **Panics and hangs contained:** ~1,000 `unwrap`/`expect`/`panic!` sites → one emulation per
  process, `catch_unwind` around the run, `Config.max_instructions`/`timeout_secs`/`max_faults`/
  `loop_limit` plus the scanner's watchdog; a crash or kill gives `Partial`.
- W→X detection via `Hooks::on_memory_write` + `on_pre_instruction` (and `Maps::drain_code_writes`);
  dumps via `Maps::read_bytes` of written-then-executed regions.

**Not used (D-99):** Speakeasy, Unicorn and Qiling (Unicorn-based, GPL-2.0; libmwemu is enough),
DRAKVUF (its licence terms also reach programs talking to it over IPC). Dynamic detonation of whole
samples belongs to Phase 11 and uses **CAPE Sandbox** (GPL-3.0) only as a separate server reached
over its REST API, never embedded.

**Dependency source:** `libmwemu` comes from crates.io (`libmwemu = "=1.0.2"`, the published
upstream `mwemu` crate), not as a git dependency — `deny.toml` allows no git sources.

Emulation is never a decisive source; unsupported instruction/API, budget exhaustion
or a missing backend give `Partial` ("emulation unavailable" / reason), never Clean.

## 2. Work packages

| WP | What | Crate / path |
|---|---|---|
| A | `av-emu-proto` (MIT OR Apache-2.0, std only): framed request/response protocol — file bytes + limits (instructions, wall time, memory, dumps, trace entries) in; events (W→X, self-modification, exception, unsupported, budget), bounded dumps and a bounded API trace out; facts only, never verdicts; a JSON frame encoding so the Python helper can implement it | `av-emu-proto` |
| B | `av-emu-worker` (AGPL bin) with the `libmwemu` backend: maps-folder setup from the host's DLLs, the constraints above, W→X tracking, dumps; launched by `av-scan` like the RAR worker (absolute path, watchdog, double budget enforcement, sandbox hook for Phase 9, never-silent fallback) | `av-emu-worker`, `av-scan` |
| C | Engine stage `Emulation` (see the WP C refresh below; skippable by the H-1 gate, D-84; cost-ordered — only packed-looking PE objects with Unknown reputation): dumps become child objects `<emu-dump:0xADDR>` scanned by the full pipeline; signals `EMU-WX-EXEC` (Info, source `Emulation`, D-112), `EMU-UNPACKED-CLEAN` (Info, H-14: caps `PE-PACKER-*` when the unpacked image is clean; never turns Malicious into Clean), `VIRUS-SELF-DECRYPT` (H-13, Suspicious) | `av-scan`, `av-core` |
| D | Capability rules (capa-rules, Apache-2.0; see the WP D refresh below): a bounded Rust matcher for the subset of the capa rule format that static features and the emulation API trace can feed (API calls, strings, numbers, bytes, characteristics), rules imported with attribution; matches become `CAPA-*` signals (Info/Suspicious, never decisive) and explain what a sample does | `av-scan`, `rules/capa/` |
| E | H-13 static candidate finder (see the WP E refresh below): entry point in the last section, or host `call/jmp rel32` into the last/added section → emulate from the candidate with tight budgets | `av-scan::pe` |

### WP C refresh (2026-11-29, before implementation)

Checked against the code after WP B (`av-scan::emu`, `av-emu-worker`, the H-1 `Stage` enum where
`Emulation` already exists as a reserved skippable stage, the WP B dedup cache):

- **Gating (cost order):** run only for whole PE/MZ objects (never a prefix) that reached the
  skippable stages (not skipped by the early-exit gate) **and** carry a packing indication
  (`PE-PACKER-*`, `PE-HIGH-ENTROPY-CODE`, a W+X section, or entry point outside code) **and** have
  reputation `Unknown`. At most a few emulations per top-level scan (configurable, e.g. 4), each with
  `EngineConfig` limits (instructions, wall time ≈ 3 s, memory, dumps, dump bytes); the top-level
  deadline still bounds everything.
- **Write→execute alone is not suspicious:** legitimate packers (UPX) also write and then execute
  their payload. `EMU-WX-EXEC` is therefore no evidence of its own (source `Emulation`, Info since
  D-112); the verdict comes from scanning the dumps — each dump becomes a
  child `<emu-dump:0xADDR>` scanned by the full pipeline (hash, YARA, PE analysis, carving), but
  **dumps are not emulated again** in Phase 6.5 (no recursion). `EMU-UNPACKED-CLEAN` (Info) when
  every dump scans clean caps the `PE-PACKER-*` contribution (H-14); it never lowers a Malicious or
  Suspicious from another source.
- **New source** `SignalSource::Emulation` with its own cap, not decisive.
- **Status:** a stage that should run but cannot (worker missing, unsupported platform — PE
  emulation is Windows-only — budget exhausted, unsupported instruction/API) makes the object
  `Partial` with the reason; on Linux development hosts packed PEs are therefore `Partial`
  ("emulation unavailable on this platform"), which is documented in TESTING.
- **Dedup and early exit:** emulation results are content results and go into the WP B cache; the
  dedup on/off differential test and fuzz invariant must keep passing with emulation enabled; the
  H-1 gate skips `Emulation` for allow-listed objects (`skipped_stages` gains `emulation`).
- **Calibration:** the System32 run prints how many files were emulated and must stay at
  0 Malicious / 0 Suspicious.
- **Acceptance for WP C:** the testkit PE with the write→execute EICAR stub is Malicious with the
  detection at `x.exe / <emu-dump:0x…>` on Windows; the UPX case (own test program packed with the
  official `upx` at test time, `#[ignore = "needs the upx tool"]`, blocking CI step on Windows after
  installing upx) unpacks to a clean dump → `EMU-UNPACKED-CLEAN`, no Suspicious from packer
  heuristics alone.

### WP D refresh (2026-11-29, before implementation)

Checked against the code after WP C and a survey of capa-rules (commit `ffd03fc`, 2026-11-06;
capa 10.0.0 source for the matching semantics):

- **Licence and import:** capa-rules is Apache-2.0 (`LICENSE.txt`, no NOTICE file, no per-file
  headers; every rule has `meta.authors`). The main (non-`nursery/`) folders are vendored
  **unmodified** at a pinned commit under `rules/capa/` (REUSE annotation `Apache-2.0`, upstream
  copyright, `THIRD_PARTY.md` entry with commit and URL); `authors`, `references`, `att&ck` and
  `mbc` are kept and shown with every match. `nursery/` (no examples, untested upstream) and
  `malware-family/` are not imported in WP D. `lib: true` rules are evaluated only as dependencies
  and never reported; `internal/limitation` rules are analysis notes, not detections.
- **What feeds the matcher:** (a) static whole-file facts of a PE object — imports, exports,
  section names, format/arch/os, and bounded ASCII/UTF-16LE strings; (b) the emulation API trace
  of `av-scan::emu` — API names in call order with the caller address, **without arguments**
  (`av-emu-proto` `ApiCall { caller, name }`) and without thread IDs (one emulated thread).
  Call-scope `number`/`string` features therefore cannot be fed yet; extending the protocol with
  bounded arguments is a separate decision once it is known what libmwemu exposes at its API hook.
- **Supported subset (tier 1):** rules whose static scope is `file` or whose dynamic scope is
  `call`, `span of calls` or `file`, using only `api`, `string` (exact and `/regex/i`),
  `substring`, `bytes`, `number` (static file facts only), `section`, `import`, `export`, `os`,
  `arch`, `format`, `match` (rule names and namespaces), `count(…)`, and `and` / `or` / `not` /
  `N or more` / `optional` with `description`. Everything else (`mnemonic`, `operand`, `offset`,
  instruction/basic-block/function characteristics, .NET features, `com/*`, `unsupported`
  dynamic scope, rules depending on unsupported rules) is **not matched and listed**: loading
  reports the exact set of skipped rules with the first unsupported feature, `av-cli rules check`
  prints it, and a test pins the counts so an upstream bump is a visible diff. Function and basic
  block rules are not approximated as file-scope rules (that would lose locality and create
  false positives).
- **Semantics equal to capa for the subset:** rules ordered topologically over `match`
  dependencies, a namespace target depending on every rule in that namespace (namespaces take
  precedence over names, as in capa); a cycle drops the rules involved and lists them; a match
  adds the rule name and all its ancestor namespaces as match features; `count()` counts distinct
  locations (call addresses / string offsets), `min == 0` with no location is true; API names
  match without the DLL part and with or without the `A`/`W` suffix; exact strings compare the
  whole string, regexes search with `.`-matches-newline (`(?s)`) and `(?i)` for `/i`; a
  `span of calls` is the 20 calls up to each call, unordered, overlapping spans of the same rule
  reported once.
- **Bounds:** the Rust `regex` crate (linear time, already in the tree through `yara-x`) with a
  compiled-size limit; a rule whose regex does not compile is listed as unsupported; per-object
  limits on strings (count and length), trace entries (the emulation limit) and matcher work,
  deadline-aware; exhaustion → `Partial` with a reason. The YAML parser is one maintained,
  pure-Rust crate admitted through `cargo deny`/`cargo audit` (no `serde_yaml`, which is
  unmaintained); rule files are bundled data but still parsed with size/depth limits and fuzzed
  (`capa_rules_parse`, plus `capa_match` over random facts).
- **Signals:** new `SignalSource::Capability`, never decisive. In WP D every capa match is
  `Info` (`CAPA-<rule name slug>` with namespace, ATT&CK/MBC and authors in the reason): it
  explains what a sample does and records evidence for Phase 7/8 and the calibration, but adds
  no points. Scoring selected capabilities is decided later with calibration data (System32 and
  a benign corpus), not in WP D.
- **Where it runs:** static file-scope rules on every whole PE/MZ object (skippable by the H-1
  gate like `fuzzy`/`icon`: `skipped_stages` gains `capabilities`); dynamic rules on the trace of
  an emulation that ran (WP C). Results are content results (dedup cache, differential test and
  fuzz invariant unchanged).
- **Implemented (D-114..D-116)** with these refinements: a rule is matched at each capa scope it
  can be fed *exactly* (call/span rules without call-argument features, file rules whose every
  dependency is exact at all its scopes; D-114 (b)); `number`/`bytes` have no feeding scope yet
  (capa allows them only at instruction/call scopes); .NET images are not matched; the bundled
  rules are compiled in by `build.rs`; limits 1,000,000 strings / 64 MiB / 20,000,000 evaluation
  steps per object.
- **Acceptance for WP D:** positive and negative test per supported feature kind and per
  statement; `match` over names and namespaces including a `lib` rule; `count()` and span
  semantics; the testkit write → execute stub's trace matches a small own test rule; the pinned
  skipped-rule counts; the System32 calibration stays 0/0 and prints the most frequent capability
  matches.

### WP E refresh (2026-11-29, before implementation)

> **Implemented** (D-117..D-119); deviations and details: the candidate runs replace the WP C
> entry-point run for a candidate object (the entry-point candidate is that run, an EPO candidate
> runs the same appended code) and stop at the first run that self-decrypts; `EMU-WX-EXEC` stays
> the packer path's signal; a candidate search cut by its bounds or the deadline makes the object
> `Partial`; the protocol checks a raw-code start offset against the sample length itself.

Checked against the code after WP C/D and D-113 (the worker's DLL closure): the emulation request
(`av-emu-proto` `Request { kind, arch, limits, sample_len }`) has no start address, the WP C gate
only emulates packed-looking PEs, and the `Emulation` source is capped at 10 with only Info
signals today (D-112).

- **What an infector looks like, as opposed to a packer:** a file infector leaves the host's code
  intact (normal entropy, imports present, the host runs normally afterwards) and adds a small
  decryptor/body, usually in the last section (appended or enlarged), reached either through the
  entry point (entry in the last section) or through entry-point obscuring (EPO: one host
  `call/jmp rel32` redirected into that section). A packer compresses or encrypts the host code
  itself. A **candidate** therefore needs (a) a structural hook — the entry point lies in the last
  section and that section is not the image's first or only code section, *or* a `call`/`jmp
  rel32` in the host's code section targets the last section — **and** (b) a host that does not
  look packed: none of the WP C packing indicators (`PE-PACKER-SECTION`, `PE-HIGH-ENTROPY-CODE`)
  on the host code section, a non-empty import table. Reputation must be `Unknown` (as in WP C).
- **Finding EPO branches:** a bounded linear-sweep disassembly of the host code section with
  `iced-x86` (MIT, already in the dependency tree through libmwemu; admitted to `av-scan` with a
  `THIRD_PARTY.md` entry), at most 16 MiB of code and 4 candidates per object, deadline-aware;
  hostile input → `clippy::indexing_slicing` clean and a fuzz target `infector_candidates`.
- **Emulating from a candidate:** the protocol gains an optional start address
  (`Request::start_rva`, an RVA inside the image, validated by the worker against the mapped image
  and the section table; `None` = the image's entry point). The protocol is unreleased, so the
  version marker changes and the decoder, encoder, fuzz target and licence-boundary test are
  updated; `av-emu-proto` stays std-only and MIT OR Apache-2.0. The worker starts the emulation
  at that address after the normal image load (D-113 closure unchanged). Each candidate counts
  against the WP C per-file cap; tight per-candidate limits (e.g. 5 M instructions, 2 s).
- **`VIRUS-SELF-DECRYPT`:** emitted when the emulation from a candidate executes memory it wrote
  itself (W→X) — i.e. the appended code decrypted and ran a body. Source `Emulation`, Suspicious,
  confidence high. The `Emulation` policy cap rises from 10 to **40** (Suspicious reachable,
  never Malicious, still not decisive); the existing emulation signals stay Info, so nothing that
  scored before changes. The decrypted body is a `<emu-dump:0x…>` child scanned by the full
  pipeline: a signature there convicts (Malicious through the child), otherwise the file is
  Suspicious. `EMU-UNPACKED-CLEAN` does not lower `VIRUS-SELF-DECRYPT` (it caps only packer
  indicators). Legitimate protectors that satisfy every condition are Suspicious at most
  (H-13 4Q "F").
- **Acceptance:** an `av-testkit` builder (in memory, never executed on the host) for a harmless
  "infected" host: a plain host code section with an import, an added last section holding an
  XOR decoder that writes the EICAR string into its own section and jumps into it; two variants
  (entry point in the last section; EPO — the host entry stays, a host `call rel32` is redirected
  into the last section). Through the fake worker on every host and through the real worker on
  Windows: `VIRUS-SELF-DECRYPT` + the EICAR dump child → Malicious. Negative tests: a packed file
  (WP C path, no `VIRUS-SELF-DECRYPT`), a host whose last section is `.rsrc`/`.reloc` without a
  branch into it, a `Known` file. The plan's executable "infector simulator" is replaced by this
  in-memory builder: nothing needs to run on the host, and simulators that write PE files would
  only add risk. The System32 calibration stays 0/0 and prints the infector candidates found.

## 3. Tests and acceptance

- A harmless test program built from repo source, packed with the official `upx` binary **at test
  time** (CI installs `upx`; the packed file is never committed; UPX licence GPL-2.0+ with its
  stub exception — we only run the tool), is unpacked and the unpacked image contains a known
  marker string found by YARA. The test needs the external `upx` tool, so it is
  `#[ignore = "needs the upx tool"]` (the documented exception for external fixtures) and runs as a
  blocking CI step on Linux and Windows.
- Synthetic W→X stub (generated by `av-testkit`): XOR-decodes EICAR into a new region and jumps
  into it → `EMU-WX-EXEC` + EICAR detected in `<emu-dump:0x…>` → Malicious.
- Infector simulator (H-13, `simulators/`, VM lock, never replicates): added section + EPO jump to
  a stub that decodes EICAR in memory → detected.
- Unpacked-clean fixture → `EMU-UNPACKED-CLEAN`, no Suspicious from packer heuristics alone.
- Budgets: instruction, time, memory and dump caps each produce `Partial` with a reason; anti-emulation
  (unsupported instruction, unknown API) → `Partial`, never Clean.
- Worker missing/crashing/hanging → `Partial` "emulation unavailable"; dedup on/off identical;
  early-exit gate skips `Emulation` only for allow-listed objects.
- Fuzz targets: `emu_proto_decode` (scanner side, both encodings), `emu_worker_run` (libmwemu in
  the worker on arbitrary bytes with small budgets: the worker never hangs past its budget, every
  crash becomes `Partial`).
- capa matcher: positive and negative test per supported feature kind; imported rules that use
  unsupported features are listed (never silently dropped); fuzz target `capa_rules_parse`.
- No-network check: a test pins `winver == None` and that no libmwemu download API is called.
- System32 calibration stays 0 Malicious / 0 Suspicious (emulation runs only on packer-flagged
  objects; record the count of emulated System32 files).

## 4. Threat-model questions (to be written into THREAT_MODEL.md)

Evasion: anti-emulation (rare instructions, timing/`rdtsc`, CPUID, PEB fields, API-hash resolution
of unimplemented APIs, long sleeps or instruction-count exhaustion, exceptions as control flow) →
emulation is one signal source, exhaustion and unsupported paths are `Partial`. Weaponization: the
interpreter on hostile code (memory corruption is impossible in safe Rust, but panics, unbounded
memory or CPU are not) → separate process, budgets, fuzzing. Failure: false positives from
legitimate packers/protectors (Suspicious only, `EMU-UNPACKED-CLEAN`), CPU cost (cost ordering,
budgets, skip gate). Blind spots: kernel-mode and multi-process behaviour, payloads fetched from
the network, staged unpacking beyond the budget, 16-bit/ARM code.

## 5. Process

Implementation by one agent at a time per work package (A+B, then C, then D, then E); each WP ends with
its tests and Windows CI. Per D-95 the next independent audit runs after Phase 8 (Phases 6.5, 7, 8
together) unless the maintainer marks this phase "audit now".
