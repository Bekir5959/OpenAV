# Local dynamic analysis: Windows Sandbox and a local CAPE VM — plan

Status: implemented, awaiting CI and the manual acceptance (branch `wsb`, from `integration`). Decisions are numbered from D-420,
threats from T-460. Related decisions: D-180..D-188 (remote analysis, consent, CAPE client,
analysis log, `Detonation` signals).

## 1. Goal

"Submit to sandbox" on the user's own Windows 10/11 Pro, Enterprise or Education PC, opt-in,
behind **one** `av-detonate` interface with two backends that the user picks in Settings
(D-427, research in `docs/RESEARCH.md` §8):

| Backend | What runs | Isolation | Effort for the user |
|---|---|---|---|
| `windows-sandbox` | the file inside **Windows Sandbox** (a disposable Hyper-V VM that ships with Windows); our ETW sensor and behaviour engine record what it does | fresh VM per run, no network by default, read-only input | enable one Windows feature |
| `cape` | the file inside a **CAPE** analysis VM: either a remote CAPE server (Phase 11, D-184) or the **local CAPE VM** of WP3 — an Ubuntu Hyper-V VM with nested KVM on the same PC, reached over an internal (host-only) switch | CAPE's guest VM inside a Linux VM inside Hyper-V; no LAN route | about 1.5–3 h of guided setup; the user supplies the Windows guest ISO and licence |

Both produce `SignalSource::Detonation` signals (cap 60, never decisive, never benign: D-185,
D-425), both need a logged consent and both write the analysis log (D-182, D-183).

```text
av-cli detonate --config CFG <FILE> [--sandbox cape|windows] [--consent-once] …
av-cli detonate --config CFG --preflight [--sandbox cape|windows]
```

Nothing of this runs in `scan`/`watch`/the service: it is a separate, explicit command (D-180 (f)).

### Options considered for "CAPE on a Windows PC"

| Option | Verdict |
|---|---|
| Hyper-V Gen2 Ubuntu 24.04 VM, nested KVM, internal switch | **chosen** for WP3 |
| WSL2 with nested KVM | rejected: no evidence CAPE works there, weaker isolation, idle shutdowns |
| VirtualBox / VMware on the host | rejected: they need VBS/HVCI/Hyper-V turned off on the host (weakens the host) |
| DRAKVUF | rejected: Xen only |
| CAPE natively on Windows | does not exist |
| Windows Home | neither Hyper-V nor Windows Sandbox: both backends unavailable (preflight says so) |

## 2. Design overview (Windows Sandbox backend)

```text
host (av-cli detonate --sandbox windows)                    Windows Sandbox (disposable VM)
──────────────────────────────────────────                  ──────────────────────────────────
1 preflight: edition, feature, hypervisor, other instance
2 consent `local-sandbox` (logged; refusal logged)
3 run dir <work>/<run>/
    in/  (mapped READ-ONLY) sample.<ext>, av-cli.exe, job.json ─►  C:\OpenAV\in
    out/ (mapped writable, size-watched)                       ◄─  C:\OpenAV\out\result.json
    openav.wsb (not mapped)
4 log `detonation_submission`
5 WindowsSandbox.exe openav.wsb ───────────────────────────► LogonCommand:
                                                               av-cli wsb-record --inside-windows-sandbox
                                                                 --job … --out …
                                                               ├ ETW sensor + behaviour engine
                                                               ├ copy sample to C:\OpenAV\run, start it
                                                               ├ record N s: process tree (descendants),
                                                               │  file / registry / network events,
                                                               │  behaviour alerts (ATT&CK ids)
                                                               ├ write result.tmp → rename result.json
                                                               └ shutdown /s /t 0
6 wait: result.json (stable) or timeout; watch out/ size
7 ALWAYS close the sandbox (stop every instance)
8 read result.json without following reparse points, ≤ cap,
  strict bounded parse → facts → Detonation signals
9 log `detonation_report` / `detonation_failure`; delete the sample copy
```

## 3. Work packages

Order: WP1 (shared) → WP2 (Windows Sandbox, the first usable deliverable) → WP3 (local CAPE VM) →
WP4 (documents). WP2 was built first, as sub-packages A–C below; commits before the renumbering
are titled `WSB (WP A)`, `(WP B, WP C)`, `(WP C, WP D)`.

### WP1 — the shared interface (`av_detonate::backend`, D-427)

- `BackendKind` (`cape` | `windows-sandbox`), default from `[detonation] backend`, overridden by
  `--sandbox`.
- `PreflightReport` with backend-generic checks (`ok`/`attention`/`blocking`/`unknown`):
  Windows Sandbox — platform, edition, feature, virtualization, another instance, memory, disk;
  CAPE — endpoint, transport, token. `av-cli detonate --preflight` prints it and starts nothing.
- `DetonationRequest` / `DetonationSummary`: the JSON shapes a client (the desktop app over IPC)
  sends and receives, the same for both backends.
- Shared consent, analysis log and `Detonation` mapping (no new rules).

Acceptance: unit tests for names, the report (ready exactly when the runner's gate passes),
request validation and the summary; CLI tests for `--preflight` and the configured default.

### WP2 — Windows Sandbox backend

#### WP2-A — formats, parser and signals (platform-independent)

`av_detonate::wsb::{config, job, result, signals}`.

- `config`: builds the `.wsb` XML from a validated [`WsbSpec`]: `<Networking>Disable</Networking>`
  unless the run asks for it, `<vGPU>Disable</vGPU>`, `<ClipboardRedirection>Disable`,
  `<AudioInput>`, `<VideoInput>`, `<PrinterRedirection>` disabled, `<ProtectedClient>Enable`
  (the host-side client runs in an AppContainer), `<MemoryInMB>`, two mapped folders (input
  read-only, output writable) at fixed sandbox paths, and the `LogonCommand`. Host paths are
  validated (absolute, no control characters, no characters Windows forbids in paths) and
  XML-escaped.
- `job`: the job file the host writes into the read-only folder (sample file name, run seconds,
  sample SHA-256, launch kind). Parsed with a size cap and `deny_unknown_fields`.
- `result`: the result schema (version 1), written by the recorder, parsed by the host as
  **hostile** input: size cap (default 8 MiB), strict schema (`deny_unknown_fields`, exact
  version), per-list caps, string length caps, control/bidi characters replaced, ATT&CK ids and
  rule ids validated; any violation rejects the whole result (logged as a failure).
- `signals`: result → `Detonation` signals (D-424).
- Fuzz target `wsb_result_parse` (and the job parser through the same target).

Acceptance: unit tests for the `.wsb` text (networking off by default, read-only input, writable
output, vGPU and clipboard off, escaping, path refusals), the parser (round trip, every cap, every
refusal, hostile strings) and the mapping (alone at most `Suspicious` 60, never `Benign` or
`Malicious`, ATT&CK ids carried); `cargo +nightly fuzz build` builds the target.

#### WP2-B — the in-sandbox recorder (`av-cli wsb-record`, hidden)

`av_detonate::wsb::record::Recorder` (platform-independent accumulator: events and alerts in,
bounded result out) and `av-cli wsb-record --job FILE --out DIR` (Windows: ETW sensor via
`av_behavior::win`, sample start, timer, result write, sandbox shutdown).

- The recorder starts the ETW sensor, waits for it to run (2 s), copies the sample out of the
  read-only folder to `C:\OpenAV\run\sample.<ext>` and starts it by extension (D-423): `exe`/`com`/
  `scr` directly, `bat`/`cmd` through `cmd.exe /c`, `ps1` through `powershell.exe -File`, `js`/
  `vbs`/`wsf` through `wscript.exe`, `msi` through `msiexec.exe /i … /qn`. DLLs and other
  extensions are refused on the host before the sandbox starts (no reliable entry point).
- Tracked set: the sample's process and every descendant (by `ProcessStart` parent or creator).
  File, registry and network events are kept for tracked processes; behaviour alerts are kept for
  every process except the recorder itself (injection into other processes shows up there).
- After N seconds (default 60, 10..=600) the result is written as `result.tmp` and renamed to
  `result.json`; then `shutdown.exe /s /t 0` ends the sandbox. Errors (sensor failed, sample did
  not start) are recorded in the result, never silent.

Acceptance: the accumulator's unit tests on Linux with synthetic event streams (tree, caps,
truncation counters, recorder excluded, alerts mapped); the Windows code type-checks with
`--target x86_64-pc-windows-msvc`; manual acceptance (§6).

#### WP2-C — host side and CLI

`av_detonate::wsb::{host, runner}` and `av-cli detonate --sandbox windows`.

- `host::preflight` over [`HostFacts`] (pure, unit-tested): Windows Home (`EditionID` `Core*`),
  feature not enabled (no `WindowsSandbox.exe`), virtualization off in firmware, hypervisor not
  running, another sandbox already running (one instance only). Each is its own error with a
  clear remedy.
- `runner::run`: consent (`local-sandbox`, D-421), run directory, `.wsb`, submission record,
  start, wait with a timeout while watching the output folder's size, **always** close the
  sandbox (also on every error path, through a guard), read and parse the result, map signals,
  report or failure record (D-183), delete the sample copy. The process side (start, find,
  stop) is behind the `SandboxHost` trait so the whole flow is tested on Linux with a scripted
  host; the Windows implementation uses `WindowsSandbox.exe`, a Toolhelp process snapshot and
  `TerminateProcess`.
- Configuration: optional `[wsb]` section in the Phase 11 configuration file (work directory,
  run seconds, timeout, memory, networking default, result cap).

Acceptance: runner tests with the scripted host for success, timeout, oversized output folder,
malformed result, missing consent (refusal logged, nothing started), preflight failures, and that
the sandbox is closed on every path; CLI tests for argument handling and refusals on Linux.

### WP3 — local CAPE VM ("CAPE in a Hyper-V VM", D-428)

PowerShell under `tools/windows/cape-vm/`, every step idempotent and resumable (a state file
records finished steps; re-running skips them; each step checks its own result):

1. `00-preflight.ps1` — edition (Pro or higher), CPU virtualization with SLAT, nested support
   (Intel VT-x/EPT on Windows 10+, AMD only on Windows 11), AVX (MongoDB 8), ≥ 16 GB RAM
   (8 GB static for the VM), ≥ 120 GB free disk; prints what is missing.
2. `01-enable-hyperv.ps1` — enables Hyper-V and its management tools; asks for a restart.
3. `02-create-vm.ps1` — internal switch `OpenAV-CAPE` with a host address on a private /24
   (no NAT, no external adapter), Gen2 VM (8 GB static, 4 vCPU, 120 GB dynamic VHDX, Secure Boot
   with the Microsoft UEFI CA template for Ubuntu), `ExposeVirtualizationExtensions`, no
   Enhanced Session, no integration services that share files.
4. `03-ubuntu-autoinstall.ps1` — the user downloads the Ubuntu 24.04 server ISO; the script
   prints the official URL and the official `SHA256SUMS` location, checks the hash before use,
   and builds a cloud-init seed (NoCloud) with a static address on the internal switch and an
   SSH key generated on the host. Never bundles or downloads images itself.
5. `04-install-cape.ps1` — over SSH: system update, `kvm-qemu.sh all <user>` (after replacing the
   `<WOOT>` placeholders), reboot, `cape2.sh base cape`, reboot; checks that `kvm-ok` and the CAPE
   services are up; binds the web/API service to the internal address only.
6. `05-api-token.ps1` — creates the API user and token (`/apiv2/api-token-auth/`), stores the
   token in a file readable only by the user, and writes OpenAV's `[cape]` section:
   `endpoint = "http://<internal-ip>:8000/apiv2"`, `allow_insecure_http = true` (documented:
   the internal switch is host-only), `token_file`.
7. `06-guest-checklist.md` + helpers — the Windows guest: ISO and licence from the user,
   Python, 7-Zip, `agent.py`, anti-detection settings, one running-state snapshot; a helper
   that checks the guest answers the agent port before the snapshot.

Rules: no script runs a sample on the host; no script exposes the API to the LAN (checked by
`00-preflight` again at the end: the switch is internal and the service listens only on the
internal address); every downloaded or user-supplied file is hash-checked; the scripts stop on
the first error (`$ErrorActionPreference = 'Stop'`) and say how to resume.

Acceptance: `PSScriptAnalyzer` clean (where available), a dry-run mode (`-WhatIf`) that prints
every action without changing anything, and the manual setup on the maintainer's PC ending with
`av-cli detonate --preflight` → ready and one EICAR / harmless batch-file submission.

### WP4 — documents

`docs/DECISIONS.md` (D-420..), `docs/THREAT_MODEL.md` (§3.45, T-460..), `docs/COVERAGE.md`,
`docs/PRIVACY.md`, `docs/ARCHITECTURE.md`, `docs/TESTING.md`, `docs/RESEARCH.md` §8, an
optional section in `docs/INSTALL.md` and a row in `docs/END_USER_TESTS.md`,
`docs/sessions/D-status.md`.

## 4. Threat model (four questions)

See `docs/THREAT_MODEL.md` §3.45 for the numbered entries; summary:

- **Bypass (evasion):** sandbox-aware samples (Windows Sandbox is easy to fingerprint: user
  `WDAGUtilityAccount`, Hyper-V devices, no user history), time bombs longer than N seconds,
  samples that need arguments, network or user interaction. Mitigation: never benign, an empty
  result changes nothing (T-460).
- **Weaponize:** the sample runs as an administrator inside the sandbox and controls the
  writable output folder: it can forge or bloat `result.json`, fill the host disk, plant reparse
  points, or kill the recorder; a sandbox escape is out of our hands. Mitigations: strict bounded
  parse, size watch with stop, no-follow open, `Detonation` cap 60 never decisive (a forged result
  can at most raise suspicion), networking off by default, ProtectedClient on, input read-only
  (T-461..T-463).
- **Failure:** feature missing, Home edition, virtualization off, a sandbox already running, the
  sandbox never writes a result, the sensor loses events. Each is detected, reported and logged;
  the sandbox is always closed (T-464).
- **Blind spot:** kernel-mode behaviour, activity before the sensor starts, processes outside the
  tracked tree (except their alerts), network connections that fail before an ETW event (offline
  sandbox), DLLs and unknown file types (refused), anything after N seconds (T-465).

## 5. Decisions taken in this plan

D-420..D-428 in `docs/DECISIONS.md`.

## 6. Manual acceptance on a Windows 11 Pro PC

CI cannot run Windows Sandbox (hosted runners have no nested virtualisation). On the
maintainer's Windows 11 Pro PC, in a normal (not elevated) PowerShell unless a step says
otherwise. Every test file below is harmless; no real malware is used.

1. Enable the feature once (administrator PowerShell):
   `Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All`,
   restart. Check: `C:\Windows\System32\WindowsSandbox.exe` exists.
2. Build: `tools\windows\build-release.ps1` (or `cargo build --release -p av-cli`). The command
   copies the running `av-cli.exe` into the sandbox, so run the release build from `dist\OpenAV`
   or `target\release`.
3. Create a test folder, e.g. `C:\wsbtest`, with `wsb.toml`:
   ```toml
   [log]
   path = "analysis.jsonl"
   [wsb]
   run_secs = 30
   ```
   and three batch files:
   - `hello.bat`: `echo hello> %TEMP%\openav-test.txt`
   - `runkey.bat`: `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v OpenAVTest /d calc.exe /f`
   - `killrec.bat`: `taskkill /f /im av-cli.exe`
4. **No consent:** `av-cli detonate --sandbox windows --config C:\wsbtest\wsb.toml C:\wsbtest\hello.bat`
   → exit 3, "no consent recorded for local-sandbox at windows-sandbox:offline", no sandbox window.
5. **Grant:** `av-cli consent --config C:\wsbtest\wsb.toml grant local-sandbox` shows the notice and
   records nothing; add `--accept` to record it. `consent … status` lists `local-sandbox` twice
   (offline granted, networked not granted).
6. **Harmless run:** detonate `hello.bat`. Expected: a sandbox window opens, closes by itself
   after about 40 s; the output shows the process tree (`cmd.exe /d /c C:\OpenAV\run\sample.bat`,
   exit 0), at least one file event, verdict from this run `Clean`; exit 0. The run directory
   (`C:\wsbtest\wsb\<time>-<sha8>\`) holds `openav.wsb` (check `<Networking>Disable</Networking>`,
   `<vGPU>Disable</vGPU>`, `<ClipboardRedirection>Disable</ClipboardRedirection>`, input
   `<ReadOnly>true</ReadOnly>`), `in\job.json`, `out\result.json`, and **no** `in\sample.bat` or
   `in\av-cli.exe`.
7. **Behaviour:** detonate `runkey.bat`. Expected: the registry value is listed under
   "values set", an `ALERT` line for a Run-key persistence rule on the sample tree with
   ATT&CK T1547.001, a `DETONATE-WSB-B-…` signal with a positive score; verdict `Suspicious`
   at most; exit 1 if the score reaches the Suspicious threshold, else 0.
8. **EICAR:** save the EICAR test file as `C:\wsbtest\eicar.com` (any EICAR source) and detonate
   it. The 16-bit COM file cannot run on x64 Windows: expected "sample not started" or a quick
   exit, `DETONATE-WSB-INCOMPLETE` when it did not start, verdict `Clean`.
9. **Timeout and close:** set `timeout_secs = 60` in `[wsb]` and detonate `killrec.bat` (it kills
   the recorder, so no result is written). Expected after ~60 s: "wrote no result before the
   timeout", the sandbox window is closed by the host, a `detonation_failure` record with outcome
   `timeout`; exit 3. Remove `timeout_secs` again.
10. **One instance:** open Windows Sandbox from the Start menu, then detonate `hello.bat` →
    refusal "another Windows Sandbox is running", nothing started, a `detonation_failure`
    record with outcome `refused`. Close it and retry → works. *Also check here that no
    `WindowsSandbox*` process stays running after a normal run (Task Manager, Details); if one
    does, every later run is refused — report it, the process list in
    `av_detonate::wsb::host::SANDBOX_PROCESSES` then needs adjusting.*
11. **Networking:** `--networking` without its own consent is refused; after
    `consent … grant local-sandbox --networking --accept` the run directory's `openav.wsb` shows
    `<Networking>Enable</Networking>`.
12. **Home edition / virtualization off** (only if such a machine is available): the error names
    the cause and the remedy and writes a `refused` record.
13. `av-cli analysis-log verify --config C:\wsbtest\wsb.toml` → the chain verifies; it holds the
    consent, submission, report and failure records of the steps above.

## 7. Handoff

- **Done:** WP A (formats, parser, signals, fuzz target `wsb_result_parse`), WP B (recorder
  accumulator and `av-cli wsb-record`), WP C (preflight, Windows host, runner,
  `detonate --sandbox windows`, `[wsb]`, consent scope `local-sandbox`), WP D (DECISIONS
  D-420..D-426, THREAT_MODEL §3.45 T-460..T-466, COVERAGE, PRIVACY, ARCHITECTURE, TESTING §31).
  Linux tests, clippy (Linux and `x86_64-pc-windows-msvc`) and fmt pass.
- **Next:** quick and full CI on the public repository (dispatched by the coordinator); the
  manual acceptance in §6 on the maintainer's Windows 11 Pro PC.
- **Open:** assumptions to confirm in §6 — the logon command runs elevated as
  `WDAGUtilityAccount` (the ETW kernel session needs it); the sandbox process names used for the
  "one instance" check and for closing (step 10); that terminating those processes closes the
  sandbox on Windows 11 24H2 and later (the recorder normally shuts it down itself).
- **Last audited commit:** none for this work (the next scheduled audit covers it, D-95).
