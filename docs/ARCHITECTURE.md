# OpenAV — Architecture (DRAFT v0.1)

> Status (2026-11-30): Phases 1–6, Phase 1.5 (static depth) and Phase 6.5 (emulation, capability rules, file-infector candidates) are implemented; their tests and acceptance checks run on Linux and on the GitHub-hosted Windows CI runner (System32 calibration 0 Malicious / 0 Suspicious, D-45). Phase 7 (static ML: feature extractor, model file and evaluator, training pipeline, and the engine stage `Ml` with calibrated signals, D-120..D-133) is done: Windows CI run 38 green, System32 0/0 with the models on. Components below marked as planned do not exist yet. The rationale for the technology choices is in `docs/RESEARCH.md`.
> Principle: **Rust is the primary language** (memory safety + speed). No Python, including for ML training. C/C++ is accepted only as a side component (e.g. `unrar`, LightGBM at training time); C/C++ code that touches untrusted data always runs in a separate low-privilege process (UnRAR: `av-rar-worker`, D-80) and is listed in `docs/DECISIONS.md`.
> Language policy (D-23): documentation, code comments and agent communication are in English.
> Licence (D-63): AGPL-3.0-or-later with an additional permission under AGPL v3 §7 (`LICENSE-EXCEPTION`: Windows/SDK/WDK components, the MSVC runtime libraries and UnRAR; D-70). Only the RAR worker and RAR protocol crates (`av-rar-worker`, `av-rar-proto`) are `MIT OR Apache-2.0` (D-80); no AGPL binary contains UnRAR.

---

## Language map

Which language lives where in this repository:

- **Rust — all first-party code.** A single Cargo workspace (edition 2024, MSRV 1.95, toolchain pinned to 1.97.0). The crates under `crates/` are: `av-core`, `av-scan`, `av-sig`, `av-ml`, `av-train`, `av-behavior`, `av-memscan`, `av-amsi` (cdylib), `av-ransom`, `av-quarantine`, `av-device`, `av-rt`, `av-update`, `av-worker`, `av-rar-proto`, `av-rar-worker`, `av-emu-proto`, `av-emu-worker`, `av-sandbox`, `av-fs`, `av-ipc`, `av-service`, `av-agent`, `av-cli`, `av-llm` and `av-testkit` (test-only).
- **C++ — third-party only.** The UnRAR 7.1 source is vendored inside the `unrar_sys` crate (83 `.cpp` / 64 `.hpp` files). It is compiled by that crate's `build.rs` through the `cc` crate with warnings disabled, and linked statically into the separate, permissively licensed program `av-rar-worker` only (D-63, D-80, `docs/RAR_WORKER_PLAN.md`); the scanner (`av-scan`) reaches it over the `av-rar-proto` pipe protocol and links no UnRAR code. The FFI declarations are hand-written (no bindgen). In the service the worker runs sandboxed (D-03, D-19; Phase 9). Known issue: its `build.rs` uses the host-side `cfg!(windows)` instead of `CARGO_CFG_TARGET_OS`, which breaks cross-compilation (a Linux→Windows build tries to link pthread).
- **C / assembly — third-party only, through `ring`.** `ring` 0.17 (BoringSSL-derived C and assembly, compiled by its `build.rs` with `cc`) arrives via `rustls` ← `ureq` ← `libmwemu` and is linked only into the AGPL program `av-emu-worker` (D-106). It is dead code there: libmwemu reaches `ureq`/TLS only through its Windows-version download path, which the worker never enables (D-107). Its build script needs MSVC's tools for the Windows target, so the Linux-hosted Windows type-check excludes `av-emu-worker` (D-105 (c)); the native Windows CI job builds it.
- **Win32 C ABI.** Reached through the `windows-sys` / `windows` crates: raw FFI to OS APIs, on Windows-only code paths.
- **C ABI exports.** `av-amsi` (cdylib) exports the COM entry points `DllGetClassObject`, `DllCanUnloadNow`, `DllRegisterServer` and `DllUnregisterServer`; the COM vtables are hand-written over `windows-sys` (D-48) and every export/method is wrapped in `catch_unwind`.
- **Pure-Rust replacements, chosen deliberately** instead of C libraries: `libbz2-rs-sys` (the bzip2 C API implemented in Rust), `miniz_oxide` (deflate), `lzma-rust2` (xz/LZMA).
- **`yara-x`** (pure Rust; embeds the wasmtime/Cranelift JIT) compiles and runs the YARA rules in `av-scan` (since Phase 1); it is not loaded into AMSI host processes (`av-amsi` uses its own literal matcher).
- **Planned, not yet in the tree:** a Rust kernel driver via `windows-drivers-rs` (bindgen over `fltKernel.h`; Phase 10), and optional C++ LightGBM at training time only.
- **Other file types:** TOML (Cargo manifests and configuration, behaviour rules `rules/behavior/`, AMSI script rules `rules/amsi/`, signer list `rules/signers/`, TLSH family list `rules/fuzzy/`, icon reference set `rules/icons/`), YAML (GitHub Actions; the vendored third-party capa-rules `rules/capa/`, compiled into `av-scan` by its `build.rs` and matched by `av-scan::capa`, Phase 6.5 WP D), Markdown (docs), and the YARA rule language (`rules/yara`, from Phase 1).
- **Build system:** Cargo only (plus `cc` for the vendored C++ and `ring`'s C/asm). There is no CMake, Make or MSBuild in first-party code.

---

## 1. Design principles

1. **No layer decides on its own.** Every layer produces an `av_core::Signal { source, direction, confidence (0–100), score, id, reason, attack, path }`; `av_core::decide` combines them → `Verdict::{Clean, Suspicious, Malicious}`. A verdict is not an action (quarantine/block is decided separately). The reasons are always logged.
2. **Untrusted data is never parsed in a privileged process.** All file parsing happens inside `av-worker` (AppContainer + job object).
3. **Handles, not paths.** Files are opened with an NT path + `OBJ_DONT_REPARSE`, operations go through the handle, and identity is tracked by file ID (+ volume serial).
4. **Events are never dropped silently.** Queue overflow, ETW `EventsLost`, worker crash → counter + log + configurable fail-open/fail-closed.
5. **Passive mode is the default.** In the early phases we only detect + report; we do not conflict with Defender.
6. **No `unwrap`/`expect`/`panic!` in service code** (enforced by clippy lints). `catch_unwind` at FFI boundaries.
7. **Platform-independent core.** Parsing, rules, scoring, ML and the quarantine format are pure logic that also compiles and is tested on Linux; Windows-specific code sits in thin adapters behind `cfg(windows)`.
8. **Honest limits.** ELAM/PPL/ETW-TI/production-signed drivers require MVI and are closed to us (see THREAT_MODEL §1). The design is user-mode first; the driver is an optional component for the test-signing VM only.

---

## 2. Process model

```
┌──────────────────────── User session (one per session) ────────────────────────────┐
│  av-tray (Tauri 2, standard user)          av-agent (session agent)                  │
│    notifications, settings, quarantine UI        Raw Input / HID timing,             │
│                                                  clipboard monitoring, user context  │
└──────────────┬───────────────────────────────────────┬──────────────────────────────┘
               │ named pipe (ACL + client signature/PID/SID verification)
┌──────────────▼─────────────────── Session 0 ─────────────────────────────────────────┐
│ av-service (SYSTEM, Windows service)                                                 │
│   ├─ orchestrator: event bus (bounded channels, backpressure)                        │
│   ├─ sensors: USN watcher · RDCW fallback · device arrival · ETW consumer · AMSI channel│
│   ├─ decision engine (av-core::verdict) · behavior engine (av-behavior)              │
│   ├─ response: quarantine, process termination, ransomware rollback                  │
│   ├─ update verifier · hash-chained log · canary/health check                        │
│   └─ worker pool manager ──► av-worker × N (AppContainer, job, handle list, mitig.)  │
│                                     inherits handles, opens no paths, returns results│
│                          └──► av-rar-worker × 1 per RAR container (MIT OR Apache-2.0, │
│                               UnRAR only; stdin/stdout av-rar-proto frames, D-80)    │
│ OpenAVWatchdog (av-service watchdog-service): is the service making progress?        │
└──────────────────────────────────────────────────────────────────────────────────────┘
 In every AMSI host process: av_amsi.dll (in-proc COM, minimal: literal script rules only, findings to a log; IPC to the service in Phase 9)
 Optional (Phase 10, test VM only): minifilter driver
```

**RAR worker (D-80..D-83).** UnRAR lives only in `av-rar-worker`, a separate program that
contains UnRAR plus permissive glue and no AGPL crate. For every RAR container `av-scan` starts
one worker (`EngineConfig::rar_worker`: by default next to the scanner executable, never via
`PATH`), sends the compressed container over stdin and receives entries, data and generic events
over stdout (`av-rar-proto`: bounded frames, archive in, entries out, the worker sends facts,
never verdicts). The worker spools the container to its own private random file (D-35) and
enforces the limits from `Open`; the scanner charges every entry and byte to its shared budget
again, kills the worker at the deadline plus 1 s, treats every frame as hostile (violation →
`Partial` + `ARCHIVE-MALFORMED`) and never falls back silently (no worker → `Unscanned`, crash →
`Partial` + `ARCHIVE-MALFORMED`). `av-cli` starts it as a plain child process; in the service the
engine runs inside the sandboxed `av-worker` and starts the RAR and emulator workers itself, so
they inherit its AppContainer token and job object (D-169; the `RarWorkerLauncher` /
`EmuWorkerLauncher` hooks stay unused).

**User interface and AGPL §13 (D-63).** The project is AGPL-3.0-or-later. Any web- or
network-facing user interface (the Phase 12 UI, a remote console or anything else users reach over
a network) must show a line with the licence and a link to the corresponding source of the running
version. The local `av-tray` UI should show the same line in its "About" view.

---

## 3. Crates and responsibilities

| Crate | Kind | Responsibility | Platform | Main dependencies |
|---|---|---|---|---|
| `av-core` | lib | **Implemented:** `Signal`, `Verdict`, `Policy`, `decide` (per-source caps, dedup by id, capped benign reduction; decisive sources Hash, YARA and the exact signer block list `SignerList`), `ScanLimits`, `Budget`, `BudgetReader`/`read_bounded`, `ScanStatus`, `Reputation`/`ReputationBasis` (H-2, D-64). Planned: events, file identity, config | pure | `serde` |
| `av-scan` | lib | **Implemented:** `engine` (per-object report tree), `hashdb` (SHA-256: text format as a sorted in-memory table ≤ 1 M entries, `AVHASHDB` v2 with a heap BinaryFuse16 filter + fan-out table and positioned record reads, offline builder `hashdb::build` — Phase 1.5 WP D, D-72–D-74), `yara` (YARA-X, validated meta), `filetype`, `archive::walk` (zip/OOXML/JAR/APK/MSIX, 7z, tar, gzip in-process; RAR4/5 through the separate `av-rar-worker` program, `archive::walk_with` + `RarWorker`, D-80), `pe` (goblin), `carve` (overlay carving candidates and region plans with exact object extents, trailing-padding measurement — Phase 1.5 WP A, D-55–D-58: `<overlay:0x…>`, `<slack:0x…>`, `<cert:0x…>` and `<trimmed>` child objects, `Engine::scan_file` reads large padded files backwards), `names`; `emu` (client of the separate emulator worker: `emu::emulate` over the `av-emu-proto` pipe protocol, absolute worker path, watchdog, double enforcement of the request's limits, never-silent `Partial` outcomes — Phase 6.5 WP B part 1, D-103; the worker program is `av-emu-worker`, located by `EngineConfig::emu_worker` / `Engine::with_emu_worker`, D-107, D-108); the **emulation stage** (Phase 6.5 WP C, D-110, D-111: `EngineConfig::emulation` — `None` by default, `av-cli` turns it on — emulates whole PE/MZ objects with a packing indication and `Unknown` reputation, at most 4 per scanned file, within per-emulation limits lowered to the scan deadline; every dump is scanned as an `<emu-dump:0x…>` child without further emulation; `EMU-WX-EXEC` (source `Emulation`, cap 10, raised to 40 in WP E, not decisive) and `EMU-UNPACKED-CLEAN` (caps the PE packer indicators); a candidate that cannot be emulated — worker missing, host without PE emulation, cap, deadline, budget — is `Partial`; results are content results in the duplicate cache, `ScanStats::emulations` counts the runs); `pe::infector` and the **file-infector runs** of the emulation stage (Phase 6.5 WP E, D-117..D-119: candidates are the entry point in the last section or a `call`/`jmp rel32` of the host code section into it, found by a bounded `iced-x86` linear sweep (≤ 16 MiB, ≤ 4 candidates, deadline-aware), in a host that does not look packed (no packer section name, host code entropy ≤ 7.2, imports present) with `Unknown` reputation; each is emulated from its address (`EmuRequest::start_rva`) with `EmulationConfig::infector_limits` under the same per-file cap, replacing the entry-point run, until one self-decrypts: `VIRUS-SELF-DECRYPT` (Suspicious, 40) and the decrypted body as an `<emu-dump:0x…>` child; fuzz target `infector_candidates`); `capa` and the **capability stage** (Phase 6.5 WP D, D-114..D-116: Mandiant capa-rules vendored unmodified under `rules/capa/` and compiled in by `build.rs`; bounded YAML (`saphyr-parser` events, own tree with depth/node/size limits), capa 10.0.0 rule semantics, an exactness analysis that evaluates each rule only at the scopes it can feed exactly — `file` from the static facts of whole native PE objects (imports, exports, sections, globals, streamed ASCII/UTF-16LE strings against one combined regex set), `call` and `span of calls` from the emulation API trace — and lists every other rule with its first reason; `EngineConfig::capabilities` — empty by default, `av-cli` loads `CapaRules::bundled` — and `capability_limits`; every match is an `Info` signal `CAPA-*`, source `Capability` (cap 20, not decisive); limits and the deadline make the object `Partial`; skipped by the early exit); per-object reputation, signer lists via `EngineConfig.signers`, clean-hash list (`Engine::with_clean_hashdb`) and the `TrustProvider` seam (Phase 1.5 WP C, D-64); `fuzzy` (TLSH digests of PE objects vs. a compiled-in family list, source `Fuzzy`, cap 40) and `icon` + `pe::resources` (bounded resource walker, own DIB/PNG decoders, integer pHash vs. a compiled-in reference set, `PE-ICON-MASQUERADE`) as the last, skippable engine stages (Phase 1.5 WP E, D-75–D-79; lists via `EngineConfig.fuzzy_families` / `icon_references`, `av_scan::lists` validation); cost-ordered `engine::Stage`s with the allow-only early exit (clean-hash hit or OS-verified `trusted` signer, zero harmful signals, complete, Clean children, no listed signer → `Fuzzy`/`Icon`/`Ml`/`Emulation`/`Capabilities` skipped and recorded in `skipped_stages`) and `Engine::definitions_fingerprint` for result caches (Phase 1.5 WP D part 2, D-84–D-87); `ml` and the **ML stage** (Phase 7 WP D, D-130..D-133: the committed main and monotone models compiled in and loaded once by `MlModels::bundled`, `EngineConfig::ml` — `None` by default, `av-cli` loads them — scores every whole native, non-.NET PE object on its EMBER2024 v3 features under the scan budget; margins in `ObjectReport::ml`, `ML-MALWARE-HIGH` / `ML-MALWARE-MEDIUM` with margin thresholds calibrated on the EMBER2024 test split, source `Ml` (cap 60, not decisive); a budget stop is `Partial`; skipped by the early exit; the models' SHA-256, thresholds and scores in the definitions fingerprint). Planned: CAB/ISO/MSI/OneNote/LNK | pure (no C++; RAR via the worker process) | `av-ml`, `yara-x`, `sha2`, `goblin`, `iced-x86` (decoder only), `zip`, `flate2`, `sevenz-rust2`, `tar`, `av-rar-proto`, `av-emu-proto`, `tempfile`, `xorf` (builder only), `tlsh2`, `toml`, `regex`, `saphyr-parser`, `av-sig`, `av-fs` |
| `av-sig` | lib | **Implemented:** pure-Rust embedded Authenticode inspection (`authenticode` + `object` + `cms`; per-signature digest result and SHA-256 thumbprint of the signer certificate's original DER), Windows `verify_os` (WinVerifyTrust + catalogs + Microsoft-root chain policy; signer thumbprint and OS-verified timestamp), `to_signals`, signer lists (`SignerList`: compiled-in `rules/signers/signers.toml` + optional file, `trusted` / `pua` / `revoked-malicious` by thumbprint) and `signature_signals` (`SIG-SIGNER-*`, the decisive `SignerList` source only for an exact, file-binding block-list hit; the signature's reputation basis) — Phase 1.5 WP C, D-64 | win + pure | `authenticode`, `object`, `cms`, `der`, `sha1`/`sha2` 0.10, `toml`, `windows-sys` |
| `av-ml` | lib | **Implemented (Phase 7 WP A, D-120..D-123):** `features` — the single EMBER2024 feature version 3 (thrember) extractor shared by training and scanning: `extract(data, &Budget)` → `RawFeatures` (the JSON shape of an EMBER2024 line) through a bounded PE reader with pefile 2024.8.26 semantics (headers, sections, imports with `ordlookup`, exports, base relocations, x64 unwind data, Rich header, overlay, warnings) and a signify-0.7.1-semantics Authenticode reader; `vectorize` → 2,568 `f32`, bit-exact with thrember (NumPy pairwise sums, sklearn `FeatureHasher`, ported glibc `log`); golden parity tests, fuzz target `ml_features`; deviations in `docs/PHASE7_FEATURES.md`. **Phase 7 WP C (D-124):** `model` — the versioned, size-capped `.oavm` file (flat 24-byte nodes with an explicit missing child, base score, feature version/count, binary logistic objective, canonical metadata, SHA-256 of the whole file, all-zero signature slot reserved for Phase 9) with a hostile-input loader (caps on size/trees/nodes/depth/metadata, forward-only children, reachability, finite bounded values; fuzz target `ml_model_load`); `eval` — the iterative evaluator with the trainer's split semantics (NaN → missing child, strict `<`, `f64` margin summed in tree order) | pure | `av-core`, `serde`, `serde_json`, `regex`, `libm` (`fma`), `sha2`; evaluator dependency-free |
| `av-train` | bin + lib | **Implemented (Phase 7 WP B, D-125..D-128), development tool, never shipped:** `sample` (stage 1) streams one EMBER2024 zip (members in parallel, bounded line reader, sample de-duplication by `sha256`), counts every stratum and keeps a seeded Bernoulli sample vectorized with `av_ml::features::vectorize` in a pool file; `train` (stage 2) draws an exact proportional stratified sample (file type × week × label) plus a disjoint validation sample, trains the main model and the monotone model (1,368 add-only features, all constrained increasing) with `perpetual`, exports both into `.oavm`, cross-checks `av_ml::eval` against the trainer's own predictions on every test row (bit-exact) and reports ROC AUC, TPR and thresholds at fixed FPRs; `calibrate` (Phase 7 WP D, D-131) evaluates the exported model files alone on the test split and chooses the margin thresholds of the engine's `Ml` signals (target FPRs, joint HIGH band, challenge rates, margin quantiles); fuzz target `train_jsonl` | runs on Linux (any host) | `av-ml`, `perpetual` (=2.5.0, `RUSTC_BOOTSTRAP=perpetual`), `zip`, `flate2`, `serde_json`, `sha2`, `clap`, `log` |
| `av-behavior` | lib | **Engine implemented (Phase 4 WP1, platform-neutral):** normalized event contract (`event`), matchers (`matcher`), bounded PID-reuse-safe process tree (`tree`), TOML rule loader/validator (`rules`, `docs/RULES.md` §2), rule evaluation with bounded partial-match state, alerts, per-process scoring and verdicts via `av_core::decide` (`engine`); rule pack `rules/behavior/`. built-in pack embedded (`builtin`). **WP2 (Windows paths type-checked, run by the CI acceptance step):** ETW real-time sensor `win` (two sessions: manifest providers + private system logger for command lines; TDH property-by-name decoding; Toolhelp32 snapshot; `QueryDosDevice` device map), platform-neutral `etw` normalizer (reorder, start merge, pid/file/registry maps, never-silent `Lost`) and fuzzed `etw_decode` | win + pure | `av-core`, `serde`, `toml`, `windows-sys` |
| `av-memscan` | lib | Phase 6 (D-51): bounded `VirtualQueryEx`/`ReadProcessMemory` region scan in overlapping chunks with a pluggable matcher (av-cli passes the av-scan YARA-X scanner), memory heuristics (private/RWX/unbacked executable memory), main-image code section vs. file after relocation masking (idea as in pe-sieve, no code taken); protected processes skipped; Linux dev backend over `/proc/<pid>/maps`+`mem` (own children only) | core + win + linux-dev | `av-core`, `windows-sys` |
| `av-amsi` | cdylib + rlib | **Implemented (Phase 5):** in-process COM server `IAntimalwareProvider(2)` (hand-written vtables, D-48), platform-neutral `script` module (streaming UTF-16LE/UTF-8 decoding and normalisation in bounded windows, Aho-Corasick literal matching over the embedded `rules/amsi/` pack in two views — as is and deobfuscated by `deobf` — `docs/RULES.md` §3), per-session condition memory (`session`), DLL-location ACL check (`acl`), bounded JSON Lines findings log with a restrictive ACL and an Application event-log fallback for lost records (D-52), HKLM configuration (passive by default, `Block` opt-in), registration used by `av-cli amsi register/unregister/status`; no YARA-X/wasmtime in-process | win + pure | `aho-corasick`, `serde`, `serde_json`, `sha2`, `toml`, `windows-sys` |
| `av-ransom` | lib | canary files, entropy/magic corruption counters, pre-write backup, rollback, SMB monitoring | win + pure | — |
| `av-quarantine` | lib | **Implemented (Phase 2):** encrypted store (`AVQ1`: AES-256-GCM + HKDF-SHA256 per item, algorithm id, header as AAD), DPAPI-wrapped master key on Windows / 0600 on Unix, quarantine/restore/list/purge by handle, never-touch list, hash-chained JSON Lines audit log | win + pure | `aes-gcm`, `hkdf`, `sha2`, `zeroize`, `getrandom`, `serde_json`, `av-fs` |
| `av-device` | lib | **Implemented (Phase 3; Windows paths unit-tested on the Windows CI runner):** USN journal sensor (`FSCTL_READ_USN_JOURNAL`, `OpenFileById`, journal-id/wrap → `Overflow`), `ReadDirectoryChangesW` sensor, device arrival (`CM_Register_Notification`, bus-type volume classification incl. ISO/VHD), `Zone.Identifier` (MotW) parser/reader, USB `autorun.inf` / hidden-folder-decoy heuristics; all parsers platform-neutral and fuzzed (`motw_parse`, `usn_parse`, `dirwatch_parse`). Planned: HID arrival (Phase 4) | win + pure | `windows-sys`, `av-fs` |
| `av-rt` | lib | **Implemented (Phase 3):** engine-independent real-time pipeline — per-file debounce (FileRef or path), bounded priority queue (removable/virtual volume, MotW, executable types first; fairness pop), verdict cache with invalidation/taint (T-38) keyed also by the target's definitions identity (`ScanTarget::definitions`, D-86), global rate limit (T-37), bounded walks for `Overflow`/`VolumeArrived`, never-silent drops (counted + rescans), `Metrics`; Linux inotify development sensor | pure (+ Linux inotify) | `av-core`, `serde`, `rustix` |
| `av-update` | lib | **Implemented (Phase 9 WP B, D-163..D-167):** canonical binary manifest with domain-separated Ed25519 `verify_strict` signatures, threshold keysets with cross-signed rotation, MAC'd update state (anti-rollback, validity window, stale-set detection), `DefinitionStore` (verify, validate by starting a worker, atomic switch, last-known-good), `DirSource` only, `openav-release`; fuzz target `update_manifest` | pure | `ed25519-dalek`, `sha2`, `hmac` |
| `av-worker` | bin + lib | **Implemented (Phase 9 WP D, D-169, D-170):** `av-worker serve` builds the full engine from the active definition set (artefacts by kind; ML models only together with their thresholds), then answers bounded binary `Scan` frames (bytes + display name, never a path) with a bounded `WorkerReport`; `client::WorkerPool` (service side: ≤ 1 MiB responses, strict decoding, one deadline per scan, crashed/timed-out/lying workers replaced, other definitions refused); fuzz target `worker_proto` | pure | `av-scan`, `av-cli` (engine construction), `av-update`, `av-sandbox` |
| `av-rar-proto` | lib | **Implemented (D-80, D-81):** generic "archive in, entries out" pipe protocol between `av-scan` and the RAR worker (bounded frames, canonical encoding, fuzz target `rar_proto_decode`); `MIT OR Apache-2.0` | pure | — (std only) |
| `av-rar-worker` | bin + lib | **Implemented (D-80):** separate program holding UnRAR and the D-19/D-35 wrapper (moved from `av-scan`, own budget), one session per process over stdin/stdout; `MIT OR Apache-2.0`, never depends on an AGPL crate (`tests/licence_boundary.rs`, CI step); own fuzz workspace `crates/av-rar-worker/fuzz`; started by `av-cli` as a child process, by `av-sandbox` in the service (Phase 9) | win + pure (+ UnRAR C++) | `av-rar-proto`, `unrar_sys`, `tempfile` |
| `av-emu-worker` | bin + lib | **Implemented (Phase 6.5 WP B, D-105..D-109):** separate emulator program, one emulation per process over the `av-emu-proto` session; standard handles isolated (protocol on private duplicates, the process's stdin/stdout/stderr on the null device); libmwemu `=1.0.2` with no `winver`/download/ISO API, no guest file system, no network endpoint; raw code mapped RWX and called with a sentinel return on every host, PE32/PE32+ images only on Windows with the host's own `System32`/`SysWOW64` (read in place; private delete-on-close sample file); request limits plus own caps (memory ≤ 1 GiB, dump ≤ 64 MiB, wall clock checked every 1,024 instructions); facts from libmwemu's hooks (write → execute with a dump taken at first execution, self-modification, exceptions, API trace) and diagnostics (unsupported APIs/instructions, missing DLLs); an optional start address (raw-code offset, or an image RVA validated against `SizeOfImage`, the section table and the mapped image after the load — Phase 6.5 WP E, D-117); `catch_unwind`; fuzz target `emu_worker_run`; started by `av-scan::emu` as a child process, by `av-sandbox` in the service (Phase 9, no network capability) | pure (+ `ring` C/asm, dead) | `av-emu-proto`, `libmwemu`, `log`, `rustix` (Unix), `windows-sys` + `tempfile` (Windows) |
| `av-emu-proto` | lib | **Implemented (Phase 6.5 WP A, D-102):** generic "sample in, facts out" pipe protocol between `av-scan` and an emulator worker (bounded frames, canonical encoding, limits with protocol caps, an optional start address since protocol version 2 (Phase 6.5 WP E, D-117), events/trace/dumps/final status, never verdicts; fuzz target `emu_proto_decode`); `MIT OR Apache-2.0` | pure | — (std only) |
| `av-sandbox` | lib | **Implemented (Phase 9 WP D, D-169):** Windows: AppContainer without capabilities (grants written only when they change), job object (kill on close, memory/process limits, UI restrictions), explicit handle list, mitigation policies, started suspended; elsewhere a plain child in its own process group (not a security boundary) | win + pure | `windows-sys`, `rustix` |
| `av-fs` | lib | **Implemented:** no-follow open of files/directories (Unix `openat2`/`O_NOFOLLOW` walk; Windows `FILE_FLAG_OPEN_REPARSE_POINT` + final-path verification), `FileId`, `SafeDir::create_new/open_child/remove_child_if_same`, delete by handle (POSIX semantics on Windows), ADS enumeration, `final_path`, `protected_system_roots` | win + pure | `rustix`, `windows-sys` |
| `av-ipc` | lib | **Implemented (Phase 9 WP C, D-168):** length-prefixed JSON frames, closed verb list, OS-based client verification (image path + hash, token, administrator), authorization table; Windows named pipe (protected DACL, remote clients rejected, first-instance flag against squatting, server verified by clients), Unix-socket development transport; `call_with_timeout` for the watchdog; fuzz target `ipc_frame` | win + pure | `serde`, `serde_json`, `sha2`, `windows-sys`, `rustix` |
| `av-service` | bin + lib | **Implemented (Phase 9 WP E, D-171):** `ServiceCore` (private data directory, configuration, tamper-evident log, definition store, worker pool, IPC verbs, heartbeat), console mode and the raw SCM host/installer on Windows. **WP G (D-176, D-177):** `integrity` — the integrity monitor over registered protected items (`ServiceCore::protect`; programs, install directory against planted modules, configuration, installation key, data-directory privacy, SCM registration and DACL on Windows), run every `monitor_interval_secs` and on `check_integrity`, alarms `tamper.*` in the log; stops refused without a one-shot administrator authorisation (`tamper.stop_attempt`). **WP F (D-172):** the progress-based watchdog (`watchdog`, `host::run_watchdog`; `av-service watchdog --supervise` in development, the `OpenAVWatchdog` service on Windows; start grace, restart, `service.restarted` delivered into the log; the service restarts a stopped watchdog, `tamper.watchdog`). **WP H (D-173):** `response` — the P-VK-1 default response policy and `ServiceCore::respond` (quarantine on decisive evidence, `detection.file` with planned/taken/softened). **WP I (D-174):** `realtime` — the `av-rt` pipeline with the `av-cli watch` sensors inside the service, scanning through the worker pool | win + pure | `av-ipc`, `av-tlog`, `av-update`, `av-worker`, `av-sandbox`, `av-fs`, `av-rt`, `av-cli` (sensors), `av-quarantine`, `sha2`, `windows-sys` |
| `av-agent` | bin + lib | **Implemented (Phase 9 WP J, D-179):** per-session alarm relay — agent role (read-only IPC), server image verified before every poll, new warning/alarm records as escaped lines or JSON Lines on standard output; notification UI Phase 12; HID keystroke timing and clipboard monitoring deferred | pure | `av-ipc`, `av-tlog`, `clap`, `serde_json` |
| `av-cli` | bin + lib | **Implemented:** `scan` (human / JSON Lines report schema 2, thread pool, no symlink/junction following, ADS records on Windows; `--hashdb`, `--clean-hashdb`, `--signers`, `--fuzzy-families`, `--icon-references`; RAR through `av-rar-worker` next to the executable), `quarantine`, `watch` (real-time via `av-rt`; inotify on Linux, `ReadDirectoryChangesW` + optional device arrival on Windows; no-follow opens; final `watch_summary` with pipeline metrics), `behave` (live ETW behaviour alerts, Windows), `amsi register / unregister / status` (Windows), `memscan` (`--pid` / `--all`), `rules check`, `hashdb build / verify / info / bench / synth` (hash DB v2 tooling and the 10 M acceptance benchmark, D-73, D-74), `icon-hash` (pHash of a PE's main icon for building reference sets, D-78), `service status / alarms / check / authorise-stop / update-apply` (client of the running service over the ACL'd IPC, server verified first, D-178), `tlog verify` (offline event-log verification, D-178), `version`; exit codes 0/1/2/3 | pure (+ `windows-sys` for the benchmark's working set) | `clap`, `walkdir`, `serde_json`, `av-scan`, `av-behavior`, `av-memscan`, `av-amsi`, `av-rt`, `av-device`, `av-quarantine`, `av-fs`, `av-ipc`, `av-tlog`, `windows-sys` |
| `av-llm` | lib | (Phase 11, optional) structured report → LLM; single vote, only in the "more suspicious" direction | pure | — |
| `av-testkit` | lib (dev-dependency only) | EICAR generator (assembled at run time), in-memory zip/7z/tar/gzip/RAR5-stored builders, the locator of the built RAR worker (`rar_worker_program`, D-83) and synthetic (cryptographically meaningless) Authenticode images for chosen signer certificates (`authenticode`, D-65) for tests; never shipped; never depends on `av-sig` | pure | `zip`, `sevenz-rust2`, `tar`, `flate2`, `authenticode`, `object`, `cms`, `der`, `x509-cert`, `spki`, `const-oid`, `sha1`/`sha2` 0.10 |

> Added to the list in `docs/PROJECT_BRIEF.md` §3 (approved): `av-train` (replacing the Python `training/` directory), `av-sandbox`, `av-fs`, `av-ipc`, `av-agent`. Rationale: security-critical primitives are gathered in a single, tested place.

---

## 4. Data flows

### 4.1 On-demand scan (Phase 1)

```
CLI → FileIdentity(open handle, file ID, size) → hand the handle over to the worker
worker: magic → (if archive) recurse within the extraction budget → hash → YARA-X → PE/signature metadata → ML features+score
      → Vec<Signal>
(as implemented, per object in `av_scan::engine::Stage` order: hash, file type, names, YARA, PE,
 signature, carve, container → allow-only early-exit gate → fuzzy, icon, ml, emulation,
 capabilities; D-84, D-110, D-114, D-130)
service/CLI: av-sig (OS trust verdict) → combine verdict → JSON report (with reasons)
```

### 4.2 Real-time (Phase 3)

```
USN (USN_REASON_CLOSE) / RDCW / device arrival → debounce + cache (file ID + USN + content hash)
→ scan queue (priority: has MotW, from USB, executable) → pipeline 4.1 → response policy
```

As implemented (Phase 3): sensors (`av-device` on Windows, inotify on Linux) push
`av_core::ChangeEvent`s into `av_rt::Pipeline` → debounce per file → bounded priority queue →
workers call `av-cli`'s `EngineTarget` (no-follow open → `Engine::scan_bytes`, ADS on Windows) →
records to the CLI output. The cache key is (file key, size, mtime; plus dev/inode/ctime on Unix;
plus the engine's definitions fingerprint since D-86), not a content hash: the pipeline never
opens files, so T-38 is covered by invalidation (change events, `Overflow`, journal-id change →
`invalidate_all`, taint of scans in flight), and an outcome made under other rules or lists —
possibly with stages skipped by the allow-only early exit — is never served. The CLI uses
`ReadDirectoryChangesW` per watched root (unprivileged); the volume-wide USN sensor is for the
elevated service. Response policy of `av-cli watch`: report only (passive mode).

Phase 9 (D-174): the service runs the same pipeline and sensors; each job is read by the service
through a no-follow handle and scanned as bytes by the sandboxed worker pool (`av-worker`), the
result goes through the default response policy (P-VK-1, D-173: reversible quarantine on decisive
evidence, trust softens only the irreversible part) and every detection is a `detection.file`
record in the tamper-evident log. The cache key adds the workers' definitions fingerprint, so an
applied update rescans.

### 4.3 Behavior (Phase 4)

```
ETW session <name>:        Kernel-Process (start/stop/image) · Kernel-File · Kernel-Registry ·
                           Kernel-Network · DNS-Client ──┐   (ProcessTrace thread, TDH by name)
ETW session <name>-kernel: system logger Process/Start ──┤   (ProcessTrace thread; command line, SID)
Toolhelp32 snapshot (at start) ──────────────────────────┤
                                                         ▼  bounded queue (overflow → Lost)
              av_behavior::etw::Normalizer: 3 s reorder · start merge · pid→creation time ·
              file-object / key-object names · Lost for every loss
                                                         ▼  contract Event (av_behavior::event)
              Engine: process tree → rules → per-process score → av_core::decide
                                                         ▼
              av-cli behave: alerts (human / JSONL), --events, summary, exit 2/1/3/0 (passive)
```

Implemented in Phase 4 WP2 (D-47). Planned later: PowerShell/WMI/TaskScheduler providers,
Security event log, response actions (`--terminate`, explicit opt-in only).

`simulators/av-sim` (workspace member, `publish = false`, **never shipped**) holds one harmless
simulator per behaviour rule; the Windows CI step `av-sim` acceptance test runs them against the
live sensor.

---

## 5. Verdict combination (first version)

- Every `Signal` carries a **direction** (`Malicious`/`Suspicious`/`Benign`/`Info`), an integer **confidence** 0–100 and an integer **score**. Implemented in `av_core::decide`; its rustdoc is the normative description.
- Decisive signals: a `Malicious` signal with confidence ≥ `Policy::decisive_confidence` (90) from a source in `Policy::decisive_sources` → `Malicious` (report only in passive mode). The default decisive sources are `Hash` (SHA-256 blocklist), `Yara` and `SignerList` (only the exact, file-binding signer block-list hit `SIG-SIGNER-BLOCKLIST`, D-64); every other source only adds points.
- Otherwise: same-`id` signals count once, harmful scores are capped per source (`Pe` 35, `Name` 35, `FileType` 20, `Archive` 45, `Signature` 60, `Limits` 30, `Ml` 60, `Behavior` 130 (D-46), `Memory` 35 (D-51), `Fuzzy` 40 (D-75); uncapped: the decisive sources), benign reduction is capped at 30, thresholds are 40 (`Suspicious`) and 100 (`Malicious`).
- Scan completeness is reported separately as `ScanStatus` (D-21); a container's verdict is the worst verdict of its children.
- "Good" signals (valid Microsoft catalog signature, do-not-touch list) lower the score, but **a "clean" vote from ML or the LLM can never** cancel another layer's suspicion signal on its own.
- Do-not-touch list (Windows components, catalog-signed Microsoft files): `Suspicious` + human approval instead of `Block`.
- All thresholds live in the configuration; the calibration report is kept under `docs/`.

---

## 6. ML pipeline (entirely Rust)

```
EMBER2024 zips (HF: joyce8/EMBER2024, Apache-2.0; Win32/Win64 train 18.2 GB, read as streams)
  → av-train sample     (stage 1, D-126: per-stratum counts, sha256 de-duplication, seeded
                         Bernoulli sample → av_ml::features::vectorize → f32 pool file; zip deleted)
  → av-train train      (stage 2: proportional stratified sample + disjoint validation sample,
                         column-major f64 matrix → perpetual 2.5.0, D-125)
     ├─ main model (all 2,568 features, unconstrained)
     └─ monotone model (1,368 add-only features, all increasing, D-127) — robustness against padding
  → exporter → `.oavm` model file (flat node arrays, D-124; Ed25519 signature slot reserved for Phase 9)
  → cross-check (av_ml::eval == trainer, bit-exact, every test row) + report (AUC, TPR/thresholds
    at FPR 1 %, 0.1 %, 0.01 %, challenge set; D-128, docs/ML_REPORT.md)
  → av-train calibrate  (margin thresholds of the engine's signals on the test split, D-131)
av-ml (agent): bounds-checked parse (`model::Model::load`) → dependency-free tree evaluator (`eval`)
av-scan::ml (engine stage `Ml`, D-130..D-132): models compiled in (`include_bytes!`), loaded once
  (`MlModels::bundled`); per whole native PE object: features::extract (scan Budget) → vectorize →
  main + monotone margin → `ObjectReport::ml`; ML-MALWARE-HIGH (main ≥ 4.3140 and monotone
  ≥ 1.6153, 40 points) or ML-MALWARE-MEDIUM (main ≥ 2.7122, 15 points); source `Ml`, cap 60,
  never decisive
```

- **No** `ort`/ONNX on the agent side (C++ DLL, perpetual RC, supply-chain risk).
- The `pefilewarnings` (88) and signify-dependent `authenticode` (8) dimensions are specific to pefile/signify; WP A reproduces them (D-120, listed deviations in `docs/PHASE7_FEATURES.md`), and the models are trained on all 2,568 dimensions as EMBER2024 stores them.
- **Hardware constraint:** training is done in this cloud container (≈15 GB RAM, 4 cores, ≈40 GB disk, ephemeral). The 2.08 M distinct Win32/Win64 training samples take ≈ 43 GB as `f64` → they do not fit; `perpetual` needs a dense `f64` matrix. Strategy (D-126): stage 1 keeps a 20 % seeded sample as `f32` on disk, stage 2 trains on a proportional stratified subsample sized to the memory budget; one model for Win32 and Win64 together (.NET and other types are out of scope).
- **Target CPU baseline:** x86-64-v1 (SSE2). Release binaries must run on older x86-64 CPUs without SSSE3/SSE4.1/AVX (pre-2011 class); `target-cpu=native` or v2+ features are **not used** at compile time, SIMD only with runtime detection.

---

## 7. Storage and file layout (Windows)

| Path | Content | ACL |
|---|---|---|
| `%ProgramFiles%\<Name>\` | binaries | SYSTEM/Admin write, everyone reads |
| `%ProgramData%\<Name>\db\` | signature DB, YARA, model (signed) | service SID + Admin only |
| `%ProgramData%\<Name>\quarantine\` | encrypted quarantine | service SID only |
| `%ProgramData%\<Name>\log\` | hash-chained log | service writes, Admin reads |
| `%ProgramData%\<Name>\config\` | signed configuration | service SID + Admin |

---

## 8. Development and test environment

- **Linux (this repository/CI):** pure crates are compiled, tested and fuzzed. Windows code is type-checked with `cargo check --workspace --all-targets --target x86_64-pc-windows-msvc --exclude av-rar-worker --exclude av-emu-worker` (rust-std only; only the two worker programs are excluded because `unrar_sys` needs the MSVC C++ toolchain and `ring`'s build script MSVC's tools; D-83 supersedes the exclusions of D-29, D-36, D-51; D-105 (c)). Both workers are built and tested by the native Windows CI job. `cargo-xwin` is not used in CI (D-15).
- **GitHub Actions `windows-latest`** (Server 2025): Windows-specific unit/integration tests; because Defender is active, EICAR tests run in an exclusion folder.
- **Local Windows 10 22H2 VM (VirtualBox, D-17):** ETW, AMSI, USN, service, simulator and (Phase 10) test-signing driver tests. Windows 11 testing needs newer hardware (24H2 does not run on pre-2011-class CPUs).
- Wine is only meaningful for pure logic tests; ETW/AMSI/USN/AppContainer/SCM are not emulated.

## 9. Addendum (HydraDragon) — proposed architecture additions

> Source: review of the HydraDragonAntivirus project (2026-11-28). **Proposal — awaiting approval;** nothing below changes accepted decisions or the phase order. Details: `docs/PLAN_ADDENDUM_HYDRADRAGON.md`.

| Proposal | Where | Architectural effect |
|---|---|---|
| Staged engine with cost order and allow-only early exit (H-1) | `av-scan::engine` | Stages: hash → file type → names → YARA → PE/signature → ML → emulation. An allow source may skip only ML/emulation/deep recursion, never hash/YARA, and only with zero harmful score so far. **Implemented in Phase 1.5 WP D part 2 (D-84–D-87):** `engine::Stage` = hash, file type, names, YARA, PE, signature, carve, container (never skippable; carving and the container walk stay unskippable in Phase 1.5) → fuzzy, icon (skippable) → ML (skippable, implemented in Phase 7 WP D, D-130) → emulation (skippable, Phase 6.5 WP C, D-110) → capabilities (skippable, Phase 6.5 WP D, D-114). One gate per whole PE/MZ object after the container walk: allow source (`clean_hash` / `trusted_signer`), no Malicious/Suspicious signal, `Complete`, Clean and complete children, no `pua`/`revoked-malicious` signer → the skippable stages are recorded in `ObjectReport.skipped_stages` instead of run; duplicates (H-10) reuse a result only when their own identity gives the same gate outcome; the `av-rt` verdict cache compares the engine's definitions fingerprint, so outcomes are rescanned after any list or rule update. |
| Reputation axis "Unknown" (H-2) | `av-core`, report | Separate from `Verdict` and `ScanStatus` (same pattern as D-21); used for prioritisation, never as an alarm. **Implemented in Phase 1.5 WP C (D-64):** `ObjectReport.reputation` / `reputation_basis` (`clean_hash`, `os_signature`, `trusted_signer`), `JobOutcome.reputation` in `av-rt`; the engine's OS trust decision comes from a pluggable `TrustProvider` (default: WinVerifyTrust on Windows). |
| Overlay carving + trimmed rescans (H-9) | `av-scan::pe`, `carve`, `engine` | **Implemented (Phase 1.5 WP A, D-55–D-58):** child-object kinds `<overlay:0x…>`, `<slack:0x…>`, `<cert:0x…>` and `<trimmed>` with `carved` / `trim` / `hashed_bytes` report fields (schema 2); `<emu-dump:0x…>` children of the emulation stage since Phase 6.5 WP C (D-110). |
| Identical objects scanned once (H-10) | `av-scan::engine` | **Implemented (Phase 1.5 WP B, D-59, audit fixes D-62):** per-top-level-scan cache keyed by SHA-256, container walk and the gzip member name derived from the object's name (bounded, no object bytes); a performance optimisation only — duplicates are charged their subtree's budget and reused only where a fresh scan would give the same result (checked differentially by tests and the `engine_carve` fuzz target); duplicates carry a bounded `duplicate_of` and `duplicate_of_index`, inherit the first object's content signals and status, keep their own name checks; `stats` on the top-level report (schema 2). |
| Match byte ranges (H-11) | `av-core::Signal`, `av-scan::yara`, `pe`, `engine`, `av-memscan` | **Implemented (Phase 1.5 WP B, D-60, D-62):** bounded `evidence {offset, length, pattern_id \| label}` on signals (never bytes; printable-ASCII labels; per-object cap shared fairly between signals), object-relative offsets plus `file_offset` on objects with a position in the top-level file; `decide` ignores evidence. |
| Hash DB v2 (H-6) | `av-scan::hashdb` | **Implemented (Phase 1.5 WP D, D-72–D-74):** `AVHASHDB` v2 — BinaryFuse16 front filter and 65,537-entry fan-out table on the heap (≈ 23 MB at 10 M entries), sorted 32-byte records read with positioned reads on a filter hit (**no mmap**, K-3), optional labels, zeroed signature slot for Phase 9; fully validated before use; built offline by `av-cli hashdb build` (later by `av-update`); kind `malicious` / `clean` checked against the slot. |
| **New crate `av-emu`** (H-12, sub-phase 6.5) | worker | Engine-neutral emulation-provider protocol (length-prefixed, versioned, domain-level frames). Default backend libmwemu (Apache-2.0) in-process inside the worker. **Protocol implemented as `av-emu-proto` (D-102), the scanner-side client as `av-scan::emu` (D-103) and the libmwemu worker as `av-emu-worker` (libmwemu admitted by D-105; D-106..D-109). The engine stage is implemented in WP C (D-110, D-111), the capability rules in WP D (D-114..D-116), the file-infector candidates in WP E (D-117..D-119).** |
| **Optional external helper `av-emu-unicorn`** (H-12) | separate repository/workspace, GPL-2.0 | Separate executable; product talks to it only over stdin/stdout with the `av-emu` protocol; one process per sample, job object + AppContainer; product works without it (`Partial: emulation unavailable`). Not a workspace member, not linked. |
| Behaviour rules with named conditions / `at_least(n)` (H-21, H-22) | `av-behavior`, `rules/behavior/` | Bounded per-process correlation state; mandatory `attack` and `false_positives` fields. |
| "Trusted processes stay monitored" (H-23) | `av-behavior` | Design rule: no static/signature verdict disables behaviour monitoring. |
| Network telemetry (H-25, optional, after Phase 9) | new crate (name TBD) | JA3 from `tls-parser`, CIDR/PSL lists; detect and report only. TLS interception is **not** proposed (H-26). |

Process model impact: one new optional child process type (emulation helper), launched by the worker
launcher (`av-sandbox`) with the same restrictions as the parsing worker.
