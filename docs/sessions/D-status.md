# Session D status — local dynamic analysis (Windows Sandbox, local CAPE VM)

Plan: `docs/WSB_PLAN.md` (WP1–WP4). Branch: `wsb` (from `integration`). Decisions D-420..D-432,
threats T-460..T-471 (`docs/THREAT_MODEL.md` §3.45), research `docs/RESEARCH.md` §8.

## Work done

- WP1 — `av_detonate::backend`: `BackendKind` (`cape` | `windows-sandbox`), `PreflightReport`,
  `DetonationRequest`, `DetonationSummary` (D-427); `[detonation] backend`; `av-cli detonate
  --preflight`; memory/disk checks for Windows Sandbox.
- WP3 additions (D-430): VM size from the host (`-Profile Balanced|Max` on 00/02, new
  `08-resize.ps1`), swap in the VM, `-Json` on every script; `tests/sizing.tests.ps1` in CI.
- D-432: sizing without refusals on small hosts (memory ≥ 3 GB, warnings below 8 GB), swap
  max(4 GB, RAM/2), disk step-down to ≥ 80 GB, `warnings` in `-Json`.
- WP5 (D-431): `09-guest-install.ps1`, unattended Windows guest from the user's ISO (best effort).
- App fix (D-429): the CAPE connection test passes `--sandbox cape`.
- WP3 — `tools/windows/cape-vm/`: resumable PowerShell setup of a Hyper-V Ubuntu 24.04 VM with
  nested KVM and CAPEv2 on an internal switch, guest checklist, isolation check (D-428); CI step
  `PowerShell tools parse` (`tools/windows/check-scripts.ps1`) in `quick.yml` and `ci.yml`.

The Windows Sandbox backend (now WP2) was built first as sub-packages A–C:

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
- WP4 — DECISIONS, THREAT_MODEL, RESEARCH §8, COVERAGE, PRIVACY, ARCHITECTURE, TESTING §31,
  INSTALL §5b, END_USER_TESTS.

## Checks run locally (Linux)

`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D warnings`, the same for
`--target x86_64-pc-windows-msvc` (excluding the two MSVC-only workers), `cargo test --workspace`,
the fuzz target builds (nightly) and ran 40 s without findings. Not available in this container:
`cargo deny`, `cargo audit`, `reuse lint`, `cargo fuzz` (no new third-party dependencies: the new
dependencies of `av-detonate` are `av-behavior`, `av-fs` and `windows-sys`, all already in the tree).

## CI request

Tip: the latest commit on `wsb` (named in the message to the coordinator). Please run quick CI and the full `ci.yml` on the public
repository. Windows Sandbox itself cannot run on hosted runners; the end-to-end check is the
manual acceptance in `docs/WSB_PLAN.md` §6 on a Windows 11 Pro PC.

## Open

- Assumptions to confirm in the manual acceptance: the logon command runs elevated as
  `WDAGUtilityAccount`; the sandbox process names used for the one-instance check and for
  closing; that terminating them closes the sandbox on Windows 11 24H2+.
- `analyze --detonate` still uses CAPE only.
- The CAPE VM scripts could not be run here (no PowerShell in this container); CI only parses
  them. Every step needs the manual run; upstream details to confirm: `uv` for `manage.py`, the
  `<WOOT>` placeholder, the CAPE service names.
- No service/IPC verb yet for the desktop app (the request/summary/preflight types exist).
