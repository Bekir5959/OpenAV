# Phase 6.5 Plan — Emulation (unpacking and write→execute detection)

> Approved as a sub-phase in D-50 (items H-12, H-13, H-14 of `docs/PLAN_ADDENDUM_HYDRADRAGON.md`);
> engines: `libmwemu` (default) and Speakeasy (optional helper), D-98. Acceptance (addendum H-12/H-14): a packed harmless test program is
> unpacked by emulation and the unpacked image is rescanned; a synthetic write→execute stub that
> builds EICAR in memory is detected at `x.exe / <emu-dump:0x…>`; a missing or failing emulator
> worker gives `Partial` ("emulation unavailable"), never Clean. Passive: emulation only produces
> signals and dumps for scanning; it never executes anything on the host.

## 1. Engines (D-98, supersedes the engine part of D-97)

Two backends behind one permissive protocol (`av-emu-proto`, MIT OR Apache-2.0), each in its own
process, never linked into the AGPL scanner:

**1. `libmwemu` — default backend** (crate `libmwemu` 1.0.2, Apache-2.0, MSRV 1.95, pure Rust on
`iced-x86`/`goblin`), run inside the AGPL program `av-emu-worker`. Constraints that make it fit the
project rules (from the 1.0.2 source, 2026-11-29):
- **No network, ever:** its only network code (`emu/winver.rs`, `ureq` + TLS, Microsoft symbol
  server) is reached only through `cfg.winver` / `set_maps_from_winver` / missing DLLs. The worker
  never sets `winver`, never calls those APIs, pre-checks that every DLL it needs exists and stops
  with `Partial` otherwise; a test pins `winver == None`; under the service the worker has no
  network capability (Phase 9 AppContainer). `ureq`/`rustls`/`ring` stay in the dependency tree as
  dead code (cargo-deny checked; `ring` needs the MSVC toolchain the Windows CI already has).
- **No shipped Windows DLLs:** `maps_folder` points at a private, read-only view of the host's own
  `System32` (x64) / `SysWOW64` (x86) DLLs plus libmwemu's small bundled data (`apiset_w11.zlib`,
  NLS/loader files from the crate). Nothing Microsoft-owned is redistributed. On Linux development
  machines only raw-code emulation (`load_code`) runs; PE emulation tests run on the Windows CI.
- **Silent:** libmwemu still has a few unconditional `println!`/`eprintln!`; the worker keeps the
  protocol on a duplicated handle and redirects its own stdout/stderr to the null device before
  emulating, so stray output can neither leak nor corrupt frames.
- **Panics and hangs contained:** ~1,000 `unwrap`/`expect`/`panic!` sites → one emulation per
  process, `catch_unwind` around the run, `Config.max_instructions`/`timeout_secs`/`max_faults`/
  `loop_limit` plus the scanner's watchdog; a crash or kill gives `Partial`.
- W→X detection via `Hooks::on_memory_write` + `on_pre_instruction` (and `Maps::drain_code_writes`);
  dumps via `Maps::read_bytes` of written-then-executed regions.

**2. Speakeasy (Mandiant) — optional second backend** (`speakeasy-emulator` 2.1.0, MIT, Python ≥
3.10, CPU engine `unicorn` ≥ 2.1.4 which is **GPL-2.0**). Because of unicorn it is used only as a
**separate helper program, never linked and never required for a verdict** (the P-HD-2 aggregate
rule): an adapter script `tools/speakeasy-helper/` (our code, **MIT** so it stays GPL-2.0
compatible) speaks `av-emu-proto` (JSON frames) over pipes, runs `Speakeasy().load_module/
run_module/get_report` with `--limits-*` budgets, and returns `memory.dynamic_code_contents` /
`final_contents` regions as dumps. Python is allowed **only** for this optional helper (the "no
Python" rule of the brief stays for the product). Not shipped in the default install; the user
installs Python + `speakeasy-emulator` and enables the helper by an absolute path in the
configuration. Unknown APIs in Speakeasy return 1 by default — results are therefore one signal
source, and disagreements between the backends are reported, not resolved.

Both backends: emulation is never a decisive source; unsupported instruction/API, budget exhaustion
or a missing backend give `Partial` ("emulation unavailable" / reason), never Clean.

## 2. Work packages

| WP | What | Crate / path |
|---|---|---|
| A | `av-emu-proto` (MIT OR Apache-2.0, std only): framed request/response protocol — file bytes + limits (instructions, wall time, memory, dumps, trace entries) in; events (W→X, self-modification, exception, unsupported, budget), bounded dumps and a bounded API trace out; facts only, never verdicts; a JSON frame encoding so the Python helper can implement it | `av-emu-proto` |
| B | `av-emu-worker` (AGPL bin) with the `libmwemu` backend: maps-folder setup from the host's DLLs, the constraints above, W→X tracking, dumps; launched by `av-scan` like the RAR worker (absolute path, watchdog, double budget enforcement, sandbox hook for Phase 9, never-silent fallback) | `av-emu-worker`, `av-scan` |
| C | Engine stage `Emulation` (skippable by the H-1 gate, D-84; cost-ordered — only PE objects with packer signals or high-entropy code): dumps become child objects `<emu-dump:0xADDR>` scanned by the full pipeline; signals `EMU-WX-EXEC` (Suspicious, source `Emulation`, never Malicious alone), `EMU-UNPACKED-CLEAN` (Info, H-14: caps `PE-PACKER-*` when the unpacked image is clean; never turns Malicious into Clean), `VIRUS-SELF-DECRYPT` (H-13, Suspicious) | `av-scan`, `av-core` |
| D | Speakeasy helper: `tools/speakeasy-helper/` (MIT Python adapter), configuration (`EngineConfig::emulators`), selection (libmwemu first; Speakeasy when configured, as a second opinion or fallback), CI step installing `speakeasy-emulator` | `tools/`, `av-scan`, CI |
| E | H-13 static candidate finder: entry point in the last section, or host `call/jmp rel32` into the last/added section → emulate from the candidate with tight budgets | `av-scan::pe` |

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
- Speakeasy helper: protocol round trip and the W→X stub through the helper, `#[ignore = "needs
  speakeasy-emulator"]` and run as a blocking CI step after `pip install speakeasy-emulator`.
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
