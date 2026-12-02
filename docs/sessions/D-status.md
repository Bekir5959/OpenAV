# Session D status — local detonation in Windows Sandbox

Plan: `docs/WSB_PLAN.md`. Branch: `wsb` (from `integration`). Decisions D-420..D-426, threats
T-460..T-466 (`docs/THREAT_MODEL.md` §3.45).

## Work done

- WP A — `av_detonate::wsb::{config, job, result, signals}`: `.wsb` generation (network off by
  default, read-only input, writable output, vGPU/clipboard/audio/video/printer off,
  ProtectedClient on, fixed logon command), job file, strict bounded result parser (hostile
  input), `DETONATE-WSB-*` signals (`Detonation`, cap 60, never decisive or benign); fuzz target
  `wsb_result_parse`.
- WP B — `av_detonate::wsb::record` (accumulator) and the hidden `av-cli wsb-record`
  (ETW sensor + behaviour engine inside the sandbox, sample start by extension, atomic result,
  shutdown; refuses to run outside the sandbox).
- WP C — `av_detonate::wsb::{host, runner}`: preflight (Home edition, feature, firmware
  virtualization, hypervisor, another instance), Windows host (start, process snapshot,
  terminate), runner (consent `local-sandbox`, run directory, wait with timeout and output cap,
  always close, no-follow read, analysis-log records); `av-cli detonate --sandbox windows`,
  `[wsb]` configuration section, `consent grant|revoke local-sandbox [--networking]`.
- WP D — DECISIONS, THREAT_MODEL, COVERAGE, PRIVACY, ARCHITECTURE, TESTING §31.

## Checks run locally (Linux)

`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D warnings`, the same for
`--target x86_64-pc-windows-msvc` (excluding the two MSVC-only workers), `cargo test --workspace`,
the fuzz target builds (nightly) and ran 40 s without findings. Not available in this container:
`cargo deny`, `cargo audit`, `reuse lint`, `cargo fuzz` (no new third-party dependencies: the new
dependencies of `av-detonate` are `av-behavior`, `av-fs` and `windows-sys`, all already in the tree).

## CI request

Tip: `89b06ee` on `wsb` (code); later commits on `wsb` only touch this file. Please run quick CI and the full `ci.yml` on the public
repository. Windows Sandbox itself cannot run on hosted runners; the end-to-end check is the
manual acceptance in `docs/WSB_PLAN.md` §6 on a Windows 11 Pro PC.

## Open

- Assumptions to confirm in the manual acceptance: the logon command runs elevated as
  `WDAGUtilityAccount`; the sandbox process names used for the one-instance check and for
  closing; that terminating them closes the sandbox on Windows 11 24H2+.
- `analyze --detonate` still uses CAPE only.
