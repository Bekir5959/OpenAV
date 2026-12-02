# Phase 10 Plan — Minifilter driver (test-signing VM only)

> Acceptance (`docs/PROJECT_BRIEF.md` §8): **a minifilter driver with pre-execution blocking and
> handle protection that is stable in the test-signing VM and leaves the system clean after
> uninstall.** Inputs: brief §8 and §5 (self-protection, "the minifilter intercepting our own reads
> → exclude our own process, deadlock tests"), `docs/PLAN_ADDENDUM_PROTECTION.md` P-1 (ELAM, PPL,
> ETW-TI), P-3 (kernel part), P-4 (execution from removable media), P-6 (blocking while a decision
> is pending; registry callback), P-VK-10 (D-71), D-14, D-41, D-100, D-101. The maintainer has given
> the go-ahead for Phase 10 (CLAUDE.md §5 "ask before anything kernel-driver related").

**Hard safety rule.** No driver is ever loaded, installed, started or test-signing-enabled on a
development machine or on a GitHub CI runner. CI only *builds* the driver and runs user-mode and
host unit tests. Loading happens only in the maintainer's test-signing VM (`docs/VM_SETUP.md`)
through the scripts in `driver/vm/`, which the maintainer runs by hand.

**Status (2026-11-30, lane 10a):** WP A1–A4 implemented on `golden-phase10a` (head `ec85c4d`) (driver workspace, pre-execution decision over the port, handle protection, VM procedure; D-200..D-209, T-260..T-274). Verified on the Linux development container (host tests, kernel crate type-checked, linted and linked against the WDK NuGet headers and import libraries); the CI `driver` job and the VM acceptance (§6) are still to run. A5/A6 remain follow-ups.

### Status — 10b (user-mode side), 2026-11-30

| WP | State | Where verified |
|---|---|---|
| B1 | Done: `crates/av-driver-proto` (D-210), final layout agreed with 10a (ExecRequest fixed part 56 B with the FileIdInformation identity, max 2,120 B; ExecVerdict 32 B; Stats 104 B; controls ≤ 24 B, NTSTATUS-only answers; `DRIVER_REPLY_TIMEOUT_MS` 3,000). Fuzz target `driver_proto_decode`. | Linux: unit + seeded property tests, no_std check (x86_64-unknown-none), clippy for x86_64-pc-windows-msvc, MSRV, fuzz 60 s |
| B2 | Done: `crates/av-driver-client` (D-211, D-212): Port trait, windows::CommPort (overlapped, cancel-and-wait gets, controls without output buffer), mock::MockPort, Dispatcher (exactly one reply per request within 2 s, fail open on timeout/overload/error, late results, Stats via the get loop); `av-cli driver status` and `driver listen` (D-214). No separate `driver mode` command: the driver resets the mode to audit on disconnect (D-203), so the mode is a `listen` option. | Linux: mock-driver integration tests incl. the real engine (EICAR blocked, clean allowed, missing file fails open); Windows type-check and clippy; Windows CI: header-layout and HRESULT-mapping tests; VM: everything that needs the driver |
| B3 | Hook defined, wiring left to the Phase 9 service: the service implements `av_driver_client::ScanService` (scan with the engine + av-rt cache, late_result → findings log, stats/incident → service log), connects with `CommPort::connect(PORT_NAME)`, starts `Dispatcher::start`, reconnects when `is_receiving()` turns false, re-registers agent PIDs with `Dispatcher::protect_pid` after each connect. av-service not edited. | — |
| B4 | Procedure only (no new binary, nothing malicious): in the VM copy a harmless system program (`copy C:\Windows\System32\whoami.exe C:\avtest\blockme.exe`), put its SHA-256 in a text hash list (`<64 hex> blockme`, from `certutil -hashfile … SHA256`), run elevated `av-cli driver listen --mode enforce --hashdb C:\avtest\block.txt --for-secs 300 --format jsonl > C:\avtest\listen.jsonl`; then `blockme.exe` fails with "Access is denied", whoami/notepad start, a listed copied DLL fails to load via rundll32; after listen stops both start again (fail open, `no_client`). The JSONL holds one `driver_request` record per decision (duration_ms = scan latency) and the final `driver_stats`; `av-cli driver status` reads counters any time. | VM (maintainer) |
| B5 | Research done (RESEARCH §7b, D-213); VM prototype of ELAM/PPL/ETW-TI not started (needs an ELAM driver build in driver/). | — |

Open VM points: which form fltlib returns for the driver's NTSTATUS on FilterSendMessage (both mapped); whether FilterGetMessage's transferred count includes FILTER_MESSAGE_HEADER (both readings accepted when consistent); opening `\\?\GLOBALROOT\Device\HarddiskVolumeN\…` through av_fs's no-follow open.

Phase 10 is run as two parallel lanes: **10a** (the driver itself, `driver/`) and **10b**
(user-mode side). §4 fixes the split and the interface between them.

## 1. Scope

| In (Phase 10) | Out (later or never) |
|---|---|
| A Rust file-system minifilter (`driver/av-driver`), WDM model, Filter Manager | KMDF, a PnP device stack |
| Own `fltKernel.h` bindings (`driver/av-flt-sys`, bindgen at build time) | Committing generated bindings or any WDK header |
| Pre-execution decision at image-section creation, handed to user mode over a filter communication port with a timeout | Driver-side scanning of file content (all parsing stays in user mode, D-41 / brief §6) |
| Policy modes `Off` / `Audit` (default) / `Enforce`; fail-open on every error and timeout | Fail-closed by default (§3 D-202) |
| Handle protection for the connected service and the processes it registers (`ObRegisterCallbacks`, process and thread handles) | Protection against a kernel-mode attacker or an administrator who unloads the driver (T-262) |
| Process exit notification to clear protected PIDs | Registry callback for exact undo (D-101; a Phase 10 follow-up WP, §5 WP A6, not in the first acceptance) |
| Clean unload (`fltmc unload`, `sc stop`), INF, VM install / verify / uninstall / clean-state scripts | Production signing, EV certificate, attestation signing, WHQL |
| CI build of the driver on `windows-2022` (the runner image that ships the WDK) | Loading the driver on any CI runner |
| ELAM / PPL-AM / ETW-TI: feasibility research and, if feasible, a test-signing-VM prototype (10b) | ELAM/PPL/ETW-TI on user machines (needs Microsoft signing and MVI, D-14/D-100) |
| — | Disk/volume filter for raw boot-sector writes (P-3 kernel part / P-VK-10 (b) stay rejected: second, boot-critical driver class) |

## 2. Research summary (sources in `docs/RESEARCH.md` §7)

- **windows-drivers-rs** (Microsoft, MIT OR Apache-2.0): crates `wdk-build` 0.6.0, `wdk-sys`
  0.5.2, `wdk` 0.5.0, `wdk-alloc` 0.4.2, `wdk-panic` 0.5.0, `wdk-macros` 0.5.2 (all 2026-10-26).
  Still marked "not yet recommended for production use". The published `wdk-sys` covers
  `ntifs.h`/`ntddk.h`/`ntstrsafe.h` (+ WDF, HID, USB, SPB, GPIO, storage) but **no Filter Manager**:
  minifilter bindings exist only as open upstream pull requests (#307 "Add fltkernel.h to base
  headers", #337, #359 "Minifilters Bindings", #761 "Add minifilter and WFP support"). Bindgen needs
  `libclang`; a WDK (or eWDK) install is required; the build runs only on a Windows host.
  `wdk-build` (build dependency) gives the WDK configuration (include paths, preprocessor
  definitions, the WDM linker arguments `/DRIVER /KERNEL /SUBSYSTEM:NATIVE /ENTRY:DriverEntry
  /NODEFAULTLIB`) and a configured bindgen builder (`BuilderExt::wdk_default`); it requires the
  static CRT (`+crt-static`), `panic = "abort"` and one WDK configuration per Cargo workspace
  (`[workspace.metadata.wdk]`), hence `driver/` is its own workspace.
- **GitHub runner images:** `windows-2022` ships *Windows Driver Kit 10.1.26100.4202* and LLVM
  20.1.8; `windows-2025` (= `windows-latest`) ships only the WDK Visual Studio extension, no WDK.
  The driver CI job therefore runs on `windows-2022`.
- **Filter Manager:** `FltRegisterFilter` / `FltStartFiltering` / `FltUnregisterFilter`, a
  `FilterUnloadCallback` is required for the driver to be unloadable; `FltCreateCommunicationPort`
  + `FltSendMessage` (IRQL ≤ APC_LEVEL, optional timeout, returns `STATUS_TIMEOUT`) +
  `FltCloseCommunicationPort`; user mode uses `FilterConnectCommunicationPort` /
  `FilterGetMessage` / `FilterReplyMessage` (`fltlib`). Image-section creation is visible as
  `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` with `SyncType == SyncTypeCreateSection` and the
  requested `PageProtection` (Windows 8+); returning `STATUS_ACCESS_DENIED` with
  `FLT_PREOP_COMPLETE` fails the mapping, which fails process creation or the DLL load.
  `ObRegisterCallbacks` and `PsSetCreateProcessNotifyRoutineEx` require the image to be linked with
  `/INTEGRITYCHECK`.
- **ELAM / PPL-AM / ETW-TI (honest feasibility).** ELAM drivers must be signed by Microsoft
  (Early Launch EKU) to load on a normal system; PPL-AM services need the ELAM driver's
  `MicrosoftElamCertificateInfo` resource to name the service's signing certificate; ETW-TI is
  available only to PPL-AM consumers. Whether a self-signed test certificate with the ELAM EKU is
  accepted under `bcdedit /set testsigning on` is stated in secondary sources but must be confirmed
  from primary Microsoft documentation and then in the VM — **10b owns this research (WP B5)**. On
  user machines none of the three is reachable without MVI membership and Microsoft signing; release
  builds say so.

## 3. Decisions to record (D-200..D-209, written into `docs/DECISIONS.md` as each WP lands)

| # | Decision (draft) |
|---|---|
| D-200 | **Toolchain and layout.** `driver/` is a separate Cargo workspace (WDK config per workspace, `panic = "abort"`, static CRT, kernel linker flags must not leak into the main workspace): `av-flt-sys` (our own bindgen over `fltKernel.h` — it includes `ntifs.h` — with an allowlist; one consistent set of types, so no `wdk-sys`, `wdk`, `wdk-alloc` or `wdk-panic` dependency), `av-driver` (the WDM `cdylib`, renamed to `openav.sys`), `av-driver-logic` (`no_std`, no FFI, host-testable decision logic). `wdk-build` is the only windows-drivers-rs dependency (build-time). No heap allocator in the driver (`alloc` is not linked); pool memory only where the kernel API demands it. Own panic handler: `KeBugCheckEx` with a project bug-check code — panics are denied by lints, the handler exists only so that a missed one is diagnosable instead of undefined. |
| D-201 | **Decision point = image-section creation.** Pre-operation callback for `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` with `SyncTypeCreateSection` and an executable `PageProtection`: this sees every EXE (before process creation) and every DLL/driver-image mapping by user-mode requestors. `IRP_MJ_CREATE` gets **no** blocking callback (it would intercept every open, including the service's own reads — brief §5 deadlock risk); the create path only skips what must never be filtered. Kernel-mode requestors, paging I/O, the connected client process and directories are passed through. |
| D-202 | **Policy: fail-open with a bounded wait.** Modes `Off`/`Audit`/`Enforce`; default `Audit` (passive first, D-41). The driver sends one request per decision with a 3 s timeout in both `Audit` and `Enforce` (no fire-and-forget: `Audit` measures the real latency that `Enforce` would add); in `Audit` the verdict is only counted, never applied. Timeout, no client, a malformed reply, an in-flight limit (64) reached or any API error → **allow**, and the event is counted (never silent: counters are read by the service over the port). Fail-closed was rejected: with the service stopped, crashed or starved, every new process and DLL load would fail, which bricks logon in the VM and turns any service bug into a denial of service of the whole machine; an attacker who can kill the service is already stopped by handle protection (D-204) or is an administrator (T-262). |
| D-203 | **Port and client.** One server port `\OpenAvPort`, maximum one connection, security descriptor from `FltBuildDefaultSecurityDescriptor(FLT_PORT_ALL_ACCESS)` (SYSTEM and Administrators only). The connecting process (PID captured in the connect callback) becomes the client: its own section creations are passed through, it is protected automatically, and only it can change the mode or register protected PIDs. Disconnect resets the mode to `Audit` and clears the protected table: every entry belongs to the lifetime of the client that registered it. |
| D-204 | **Handle protection.** `ObRegisterCallbacks` (process and thread types, pre-operation, create and duplicate): for handles opened to a protected process by another process from user mode, remove `PROCESS_TERMINATE`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`, `PROCESS_SUSPEND_RESUME`, `PROCESS_SET_INFORMATION`, `PROCESS_DUP_HANDLE` (process) and `THREAD_TERMINATE`, `THREAD_SUSPEND_RESUME`, `THREAD_SET_CONTEXT`, `THREAD_SET_INFORMATION`, `THREAD_SET_LIMITED_INFORMATION`, `THREAD_IMPERSONATE`, `THREAD_DIRECT_IMPERSONATION` (thread). Kernel handles and the process's own handles are untouched. Protected set: a lock-free fixed table of 16 PIDs (CAS slots, any IRQL), entries removed in the process-exit notification before the PID can be reused. |
| D-205 | **Wire protocol owned by 10b** (`crates/av-driver-proto`, agreed with 10b; its decisions D-210..D-219, `no_std`, no dependencies, fixed-size little-endian frames with explicit encode/decode and a fuzz target). The driver never casts a user buffer to a struct: every buffer from user mode is length-checked and decoded by the protocol crate. |
| D-206 | **Altitude and load order.** Test altitude `324570.7` (FSFilter Anti-Virus range 320000–329998; changed by D-232 from `328010`, which is Microsoft Defender's `WdFilter` altitude and made the load fail with an altitude collision), not allocated by Microsoft and not in its list of allocated altitudes; used only in the VM and on the disposable CI runner; **a production altitude must be requested from Microsoft before any release**. Start type demand (`SERVICE_DEMAND_START`), never boot or system start, so a broken driver cannot prevent the VM from booting. |
| D-207 | **CI and signing.** The driver job runs on `windows-2022` (WDK present), builds the release driver, produces `openav.sys` + INF + catalog, signs them with a **throw-away self-signed test certificate generated in the job** (private key never leaves the runner, never stored), uploads the package and the public `.cer` as an artifact. It never runs `bcdedit`, `sc create`, `fltmc load` or any installer. |
| D-208 | **VM procedure** (`driver/vm/*.ps1`): install (trust the test certificate in `LocalMachine\Root` + `TrustedPublisher`, install from INF, `fltmc load`), verify (`fltmc filters/instances`, smoke checks), uninstall (`fltmc unload`, INF uninstall, delete service key, remove files, remove the certificate by thumbprint), and a clean-state check that compares a snapshot of the relevant state taken before install with the state after uninstall and fails loudly on any difference. |
| D-209 | Reserved for the ELAM/PPL/ETW-TI outcome (10b) or the registry-callback WP. |

## 4. Split between 10a and 10b

### 10a — the driver (`driver/`)

| WP | Content | Verified where |
|---|---|---|
| A1 | `driver/` workspace, `av-flt-sys` (bindgen build script over `fltKernel.h` via `wdk-build`, allowlist, `fltmgr.lib` link), `av-driver` skeleton: `DriverEntry`, `FltRegisterFilter`/`FltStartFiltering`, `FilterUnload`, `InstanceSetup` (attach to NTFS/ReFS/FAT/exFAT disk volumes; decline network, named-pipe and mailslot volumes), `InstanceQueryTeardown`; own panic handler; INF; `av-driver-logic` with host tests; CI build job | Linux: `av-driver-logic` fmt/clippy/test; CI `windows-2022`: driver build, clippy for the kernel target; VM: load/unload |
| A2 | Communication port (create/connect/disconnect/notify callbacks, one client, client PID), pre-acquire-section callback building the request through `av-driver-proto`, `FltSendMessage` with timeout, reply decode, policy modes, bounded in-flight counter, statistics query | Linux: decision logic tests (mode × outcome table, in-flight limit, reply validation); CI: build; VM: audit and enforce runs with the 10b client |
| A3 | Handle protection: `ObRegisterCallbacks` (process + thread), protected-PID table, `PsSetCreateProcessNotifyRoutineEx` exit cleanup, `/INTEGRITYCHECK` | Linux: table and access-mask tests; VM: `taskkill /f` and `OpenProcess(PROCESS_TERMINATE)` against the service fail, own handles work |
| A4 | VM scripts (install, verify, uninstall, clean-state), `docs/VM_SETUP.md` §5 driver procedure, TESTING, THREAT_MODEL (T-260..T-274), ARCHITECTURE proposal, THIRD_PARTY, RESEARCH | Script syntax on the CI runner (PowerShell parser, no execution of install steps); VM by the maintainer |
| A5 (follow-up) | Driver-side verdict cache in a stream context, invalidated on write/set-information | after first VM acceptance |
| A6 (follow-up) | Registry callback (`CmRegisterCallbackEx`) capturing old values for P-6 undo | separate plan update, after first VM acceptance |

### 10b — the user-mode side (main workspace)

| WP | Content |
|---|---|
| B1 (**first, blocks A2**) | `crates/av-driver-proto` (final shape agreed with 10b on 2026-11-30): `no_std`, `forbid(unsafe_code)`, zero dependencies, byte-level little-endian codec; 16-byte header ("OAVD", version 1, kind, body length, reserved); kinds `ExecRequest` 0x0101 (driver→user, reply expected: request ID, PID, process creation time, `FileIdInformation` identity (u64 volume serial + 128-bit file ID), flags `EXEC_IMAGE`/`EXEC_DATA`/`REMOVABLE`/`PATH_TRUNCATED`, NT path UTF-16LE ≤ 1024 units), `Stats` 0x0102 (driver→user, no reply), `ExecVerdict` 0x0201 (32 bytes as received by the driver: request ID, allow/block), control `SetMode`/`ProtectPid`/`UnprotectPid`/`QueryStats` 0x0301..0x0304 (≤ 24 bytes). **Kernel constraint:** control messages are answered with an NTSTATUS only (the message-notify output buffer is a raw user pointer that needs SEH, which Rust lacks; input is captured with `MmCopyMemory`) and `QueryStats` is answered by a `Stats` message. Exactly one encoding per message; host tests and fuzz targets |
| B2 | User-mode port client (`FilterConnectCommunicationPort`/`FilterGetMessage`/`FilterReplyMessage` over `windows-sys`), a worker pool that answers `ExecRequest` with the engine verdict and the `av-rt` cache, a deadline below the driver timeout, `av-cli driver status|mode|listen` for VM testing |
| B3 | Service integration hooks: register the service and agent PIDs as protected, mode configuration, counters into the service log |
| B4 | Acceptance harness for the VM: a harmless test EXE whose hash is on a test block list (no malware, no EICAR execution), a DLL-load test, latency and counter report |
| B5 | ELAM / PPL-AM / ETW-TI research with primary sources, recorded requirements, prototype in the VM if feasible |

Interface rule: 10a does not duplicate the protocol; until B1 lands, A1/A3/A4 proceed without it. Fail policy agreed with 10b: default audit and fail-open on every failure (D-202); the client answers within 2 s, below the driver's 3 s timeout.

## 5. Order

A1 → (B1) → A2 → A3 → A4; 10b runs B1 first, then B2..B5. Each WP: commit, push
`golden-phase10a`, checks of §7.

## 6. Acceptance (maintainer, in the VM)

1. `driver/vm/install.ps1` installs and loads; `fltmc filters` lists `OpenAVFilter` at 324570.7 (D-232);
   `fltmc instances` shows instances on the system volume.
2. With the 10b client in `Audit`: starting `notepad.exe` and loading a DLL produce requests and
   are allowed; counters show no drops.
3. In `Enforce` with a test block entry: the blocked harmless test EXE fails to start
   (`STATUS_ACCESS_DENIED` / "Access is denied"); others start.
4. Stopping the client: programs still start (fail-open), counters record "no client".
5. Handle protection: `taskkill /f /pid <service>` from an elevated prompt fails with access
   denied; after the service exits, its PID is gone from the table.
6. 1 hour of normal use (browser, Explorer, builds of nothing) without a bug check; Driver
   Verifier (`verifier /standard /driver openav.sys`) enabled for one run.
7. `driver/vm/uninstall.ps1` then `driver/vm/clean-check.ps1` reports no difference from the
   pre-install snapshot (service key, `Instances` keys, files, certificate stores, filter list).

## 7. What CI can and cannot verify

| Can | Cannot |
|---|---|
| Host tests of `av-driver-logic` (Linux, all CI) | Handle protection with the service (§6 step 5) |
| Build + clippy of `av-flt-sys`/`av-driver` for `x86_64-pc-windows-msvc` on `windows-2022` | Driver Verifier, long-run stability, deadlocks (§6 step 6) |
| INF validation with `infverif` from the runner's WDK, catalog creation (`inf2cat`), test signing | Interaction with third-party filters beyond the runner's Defender |
| PowerShell parse check of the VM scripts | Any machine other than a disposable one |
| Job `driver-load` (D-223): install, load, `verify.ps1`, §6 steps 2–4 with `av-cli driver` (`acceptance.ps1`), unload, uninstall, clean check — on the disposable runner, which ships with test signing on | |

On the Linux development container none of the Windows-only crates can build (no WDK headers,
no MSVC linker); this is stated in every commit report.

## 8. Threat-model questions (T-260..T-274, details in `docs/THREAT_MODEL.md` §3.35)

- **Bypass:** a process that maps an image while the service is down (fail-open, T-260); images
  mapped by kernel-mode requestors (T-261); an administrator unloading the filter (`fltmc unload`,
  T-262); a file changed between the decision and the mapping (T-263).
- **Weaponize:** a malicious client connecting to the port to block arbitrary programs or protect
  malware (T-264: SYSTEM/Admin-only port, one client); crafted replies (T-265: decoder in the
  protocol crate); flooding requests to starve the system (T-266: in-flight limit, fail-open).
- **Failure:** a bug check from a kernel bug (T-267: no allocations, no panics, every buffer
  checked, Driver Verifier run); a deadlock when the service's own I/O is intercepted (T-268:
  client PID pass-through, no create interception); an unload that leaves callbacks registered
  (T-269: ordered teardown).
- **Blind spot:** network volumes, scripts (not images), in-memory loads (reflective DLLs) and
  executions that never create an image section (T-270); PIDs reused between exit and cleanup
  (T-271).

## 9. Licensing

- The driver crates are first-party AGPL-3.0-or-later with the §7 permission; the kernel and
  `fltmgr.lib`/`ntoskrnl.lib` are system libraries in the AGPL sense.
- `wdk-build` and its dependencies (incl. `bindgen`, `windows`) are MIT OR Apache-2.0 / BSD-3-Clause;
  `cargo deny` runs for the driver workspace with the main `deny.toml` policy.
- bindgen output is derived from Microsoft's WDK headers; it is generated into `OUT_DIR` at build
  time and **never committed** or redistributed in source form; no WDK header is vendored.

## 10. Proposed CLAUDE.md / ARCHITECTURE language-map changes (for the coordinating session)

CLAUDE.md §2 table, new row after "C ABI exports":

| **Rust (kernel mode)** | `driver/` (own Cargo workspace: `av-flt-sys`, `av-driver`, `av-driver-logic`) | Phase 10 minifilter: pre-execution decision at image-section creation, filter communication port, handle protection; test-signing VM only | `cd driver && cargo build --release` on a Windows host with the WDK + LLVM (`windows-2022` CI job); `wdk-build` + bindgen over `fltKernel.h` at build time |

CLAUDE.md §2 "Cross-language links": add "**Rust → Windows kernel (C ABI)** through our own bindgen
output over `fltKernel.h` (`driver/av-flt-sys`, generated into `OUT_DIR`, never committed)"; replace
the "Planned: kernel driver …" sentence with that. CLAUDE.md §4: add the driver checks (§7 above).
`docs/ARCHITECTURE.md`: replace "Planned, not yet in the tree: a Rust kernel driver …" with the
same description and add `av-driver-proto` to the crate table (10b).

## Handoff (2026-12-02, Phase 10 done except Driver Verifier)

- **Done:**
  - §6 steps 1–4 and 7 (run 64).
  - §6 step 5: handle protection with the installed service. `service-acceptance.ps1`: enforce
    denial, `taskkill /f` refused, audit and fail-open after the authorised stop, with no PID
    left protected.
  - §6 step 6: one hour of ordinary use with the installed service in enforce mode. `soak.ps1`,
    CI job `driver-soak`.
  - All of it is green in full `ci.yml` run 46780383452 (public repository, tree of `dev`
    11155c7). The minifilter's service is named `OpenAVFilter` (D-272).
- **Remaining:** Driver Verifier (`verifier /standard /driver openav.sys`, §6). It needs a
  reboot of a VM that CI does not provide (D-268), so it stays a maintainer item in the
  test-signing VM.
- **Next:** the integration and the final audit (see `docs/PHASE9_5_PLAN.md`, Handoff).
- **Open problems:** M-26 deferred (kernel change).
- **Last audited commit:** unchanged; the Phase 10 work after the 8–11 audit is not audited yet.
