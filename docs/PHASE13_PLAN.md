# Phase 13 plan: lessons from the first end-user test

The first end-user test on a real PC (test-signed driver in enforce mode, response policy on)
showed three gaps:

1. **WannaCry was not recognised before it ran.** `main` ships no third-party signatures, so the
   static layers reached *Suspicious* only. The driver does not block *Suspicious*.
2. **WannaCry ran again after it was stopped.** The ransomware guard suspended it and rolled the
   files back, but the binary stayed in place. When it was started again, everything began anew.
3. **RedBoot encrypted files and overwrote the MBR within seconds.** Raw disk writes
   (`\\.\PhysicalDriveN`) pass below the file-system minifilter. The machine restarted before any
   rollback could run.

Each phase below ends with its acceptance criterion met and a green full `ci.yml` run of the
exact tree; it is then fast-forwarded to `main`, so it can be tried on the test PC on its own.
The audit schedule (D-95) applies: an audit after three phases and at the end.

## Phases

| # | Work | Acceptance criterion | How it is tested |
|---|---|---|---|
| 1 | **Third-party signatures in `main`** (`rules-import`, D-284). Rules compile once per process. The update path must not recompile under an IPC deadline: compile before the answer is awaited, or answer first and switch when ready. | The `rules-import` tree passes the full CI, including the System32 calibration with 0 Malicious and 0 Suspicious, after false-positive rules go into `drop.txt`. `update-apply` stays within its deadline. | Full CI; `windows_*` service tests; System32 step |
| 2 | **Remember convicted programs.** A process tree convicted by the guard or the behaviour engine puts its image's SHA-256 into a local block list: an administrator-only file in the data folder, read by the engine as a decisive hash. The image is moved into the vault. The driver refuses the same content at its next start. | A simulator convicted once is blocked before it runs the second time, with a `driver.detection` record and no new indicators. | Unit tests in `av-service`; driver-load acceptance (CI) with the ransomware simulator started twice |
| 3 | **Stricter rule for elevated unknown programs.** When an image without a trusted signature starts elevated, the driver blocks it at *Suspicious* (configurable, on by default in enforce mode). The guard freezes an elevated unknown tree at its first destructive indicator (shadow-copy deletion, raw-disk open), without waiting for the score. | The elevated shadow-delete simulator is stopped at its first command. A signed system tool is not affected. | Behaviour and guard unit tests; Windows acceptance step |
| 4 | **Canaries on by default.** The guard's opt-in canary files are placed in the protected folders. The first write to one suspends the writer. | The ransomware simulator is suspended at its first canary write. The System32 calibration is unaffected. | Guard unit tests; service guard acceptance |
| 5 | **Driver: process, registry and pre-write callbacks.** `PsSetCreateProcessNotifyRoutineEx` (deny creation of block-listed and *Malicious* images, with the creator known); `CmRegisterCallbackEx` (protect the service and Defender policy keys, Run keys audit); minifilter pre-write on protected folders for a frozen tree. | `driver-load` acceptance shows each callback's denial and audit records. Unload is clean. Driver Verifier runs in the VM (maintainer item). | Driver logic host tests; `driver-load` CI job |
| 6 | **Disk filter: raw disk and MBR protection.** An upper filter on the disk class denies writes to sector 0 and to the GPT/VBR areas from processes outside an allow list (Windows setup, `bcdedit`/`bcdboot`, signed disk tools). Test signing and VM first; fail-open on any internal error. | A raw-disk write simulator (`av-sim mbr-write-dryrun`, writing a scratch VHD's MBR) is denied. The scratch disk is intact. Boot is unaffected over 20 restarts in the VM. | `driver-load` CI on a scratch VHD; VM soak (maintainer) |
| 7 | **ELAM driver and PPL-AntiMalware service** (test signing). An early-launch driver classifies boot drivers; the service runs as a protected anti-malware process when the ELAM driver carries its certificate hash. First check that test-signed ELAM and PPL work: RESEARCH §7b (Microsoft HLK) and §9 (HydraDragon) disagree on whether test signing is enough. | In test-signing mode the service starts as PPL. `taskkill /f` as administrator fails. The ELAM driver reports boot drivers. | VM procedure; documented in `docs/VM_SETUP.md` |
| 8 | **HydraDragon review** (ideas only; licence checked, no code copied unless the licence allows it). | A short research note in `docs/RESEARCH.md` with the ideas taken over into this plan. | Review |
| 9 | **Start-up rules and the installer.** Covers: <br>• service start order (the filter before the service, the service before the watchdog, service dependencies set); <br>• no delayed start; <br>• the desktop app at logon retries until the service answers, with one Run value and no duplicate tray; <br>• `install.ps1` / `install-full.ps1`: upgrade in place (stop, replace, start), a log file, prerequisite checks with clear messages, idempotent re-runs, and uninstall removing Run values, AMSI and the driver; <br>• refusing a pre-created install folder whose owner or ACL is not the expected one (directory squatting, RESEARCH §9). | A fresh install and an upgrade on the CI runner both end with `service status` running, the Run value present once and the app reaching the service after logon. A second `install.ps1` run upgrades instead of failing. | New Windows CI acceptance step for install, upgrade and uninstall; parse check |

## Handoff

- **Done (code, Linux tests and quick CI):** WP 8 (RESEARCH §9). WP 1: rules import with the System32 false positives dropped (D-433), `engine_carve` on first-party rules (D-437), the built-in rule text masked in the programs (D-438: unmasked, it made the engine judge `av-cli.exe` malicious and the driver refuse it). WP 9: the service loads the filter, installer upgrade/log/squatting check, installer acceptance step (D-434). WP 2: block list of convicted images (D-435). WP 3: elevated-unknown rule in the driver path and the guard (D-436). WP 4: canaries on by default, the first canary write convicts (D-439). Branches stack: `rules-import` → `phase13-wp9` → `phase13-wp2` → `phase13-wp3` → `phase13-wp4`.
- **Next:** full CI green on `rules-import` (then `integration` and `main`); merge the latest `rules-import` into the stack and run one full CI on `phase13-wp4`; the overdue audit (D-95) over WP 1, 9, 2, 3, 4 from base 3f46e4f; then WP 5 (driver callbacks), WP 6 (disk filter), WP 7 (ELAM/PPL).
- **Open:** EV certificate and MVI membership are maintainer decisions (D-100/D-101). Without them, phases 5–7 run with test signing only.
- **Last audited commit:** 3f46e4f (`docs/audits/2026-12-02-end-of-work.md`).
