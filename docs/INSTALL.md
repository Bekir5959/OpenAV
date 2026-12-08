# Installing OpenAV on a Windows PC

OpenAV is a test build for Windows 10/11 x64 machines, built from source: no installer is published
and there is no release. **Install it on a test computer, not on a machine you depend on.** It
runs next to Microsoft Defender and does not replace it (passive first, `docs/PROJECT_BRIEF.md`).

## 1. Prerequisites (once)

| What | Where | Why |
|---|---|---|
| Windows 10 22H2 or Windows 11, x64, an administrator account | — | The service, the watchdog and the ETW sensors need administrator rights at install time |
| Visual Studio 2022 Build Tools, workload "Desktop development with C++" (MSVC v143 + a Windows 11 SDK) | <https://visualstudio.microsoft.com/visual-cpp-build-tools/> | Linker and C compiler for the Rust MSVC target (UnRAR in `av-rar-worker`, `ring` in `av-emu-worker`). You accept Microsoft's licence terms yourself (D-15). |
| Rust (rustup) | <https://rustup.rs> | `rustup` installs the pinned toolchain 1.97.0 from `rust-toolchain.toml` automatically on the first build |
| Git | <https://git-scm.com> | To clone the repository |
| Microsoft Edge WebView2 Runtime | Preinstalled on Windows 11 and current Windows 10 | The desktop app (Tauri 2) renders in WebView2 |
| *Optional:* WDK + LLVM, test-signing mode | `docs/VM_SETUP.md` | Only for the kernel minifilter (section 5); everything else works without it |

## 2. Build

In a normal (non-elevated) PowerShell:

```powershell
git clone <repository URL> OpenAV
cd OpenAV
powershell -ExecutionPolicy Bypass -File tools\windows\build-release.ps1 -WithSimulators
```

- The first build takes 20–40 minutes; later builds are incremental.
- The result goes to `dist\OpenAV\`: the service (`av-service.exe`), the scan worker
  (`av-worker.exe`), the RAR and emulator workers, the command line (`av-cli.exe`), the desktop app
  (`av-desktop.exe`), the tray (`av-tray.exe`), the alarm relay (`av-agent.exe`), the licence and
  this guide.
- `-WithSimulators` also builds the harmless test simulators into `dist\test-tools\` for
  `docs/END_USER_TESTS.md`. They never go into the installation folder.

Everything the engine needs is compiled into the programs: the YARA rules (`rules/yara`: the
project's own and about 9,600 imported third-party rules and hash indicators from ReversingLabs and
Neo23x0 signature-base, D-284), the
behaviour rules (`rules/behavior`), the AMSI script rules, the capability rules (`rules/capa`),
the signer lists, the TLSH families, the icon references and both static ML models (`models/`).
No download, no account and no cloud are involved.

## 3. Install

In an **elevated** PowerShell (Run as administrator), in the repository folder:

```powershell
powershell -ExecutionPolicy Bypass -File tools\windows\install.ps1
```

**Defaults:**
- **Real-time protection:** every user profile (`C:\Users`).
- **Ransomware guard and behaviour engine:** protects the current user's Documents, Pictures and Desktop. It plants a few hidden decoy files (`~$openav-canary-….docx`) there; a program that writes to one is suspended at once. They are removed when the service stops; Settings can turn them off.
- **Network monitor:** on (passive: connections and DNS per process). Indicator lists live in `C:\ProgramData\OpenAV\net-lists\` (service) and `C:\Program Files\OpenAV\net-lists\` (the app's capture analysis). The installer puts the imported third-party lists into both: signature-base C2 IOCs, abuse.ch Feodo and JA3 (D-284). Add your own lists there (format: `rules/net/README.md`).
- **Response policy:** on (P-VK-1). A *Malicious* file is moved into the encrypted vault; a ransomware process tree is suspended and its changes are rolled back. Use `-Passive` to only detect and report.

**Options:**
- `-Watch C:\Users,D:\Data` and `-Protect <dir>,<dir>` replace the defaults.
- `-Passive` turns the response policy off (detect and report only).
- `-Driver <package> [-Enforce]` installs the minifilter (section 5). In enforce mode a *Suspicious* program that nothing vouches for (no trusted signature, no known-clean hash) is also refused when an administrator or a service starts it (`block_elevated_unknown`, D-436).
- `-NoNetworkMonitor` leaves the network monitor off (Settings can turn it on later).

**What the installer does (D-434):**
- Writes a log of the run to `%TEMP%\openav-install-<time>.log` (the path is printed at the end).
- Checks the prerequisites: 64-bit Windows 10/11, the built programs, and that
  `C:\Program Files\OpenAV` and `C:\ProgramData\OpenAV`, if they already exist, belong to SYSTEM
  or the Administrators group. A folder another account created in advance is refused (it could
  hand the service planted keys or settings); remove it and run the script again.
- Copies the programs into `C:\Program Files\OpenAV`; the service refuses any folder that
  non-administrators can change (D-231).
- Creates the service **OpenAV** and its watchdog **OpenAVWatchdog** (automatic start, not
  delayed), with the data folder `C:\ProgramData\OpenAV`. With the driver, the service loads the
  demand-start minifilter itself when it starts, also after a restart.
- Registers the desktop app to start in every user session (one Run value). The app keeps a
  single instance and keeps retrying until the service answers, so it does not matter which of
  the two starts first at logon.

**Upgrade:** run the same command again with the new build. The script authorises the stop,
removes and recreates both services from the new programs and keeps the data folder (event log,
keys, vault, findings). The configuration is written again from the script's options, so pass
the same `-Watch`/`-Protect`/`-Passive`/`-Enforce` options as before; settings changed in the app
since then return to those values. An installed driver stays installed; `-Driver <package>`
replaces it.

After the script prints `OK`, sign out and in again (or start
`C:\Program Files\OpenAV\av-desktop.exe`). The tray icon and the main window appear, and
Overview shows today's numbers and the protection state.

**Check from a terminal:**

```powershell
& "C:\Program Files\OpenAV\av-cli.exe" service status
& "C:\Program Files\OpenAV\av-cli.exe" service alarms
```

## 4. Settings, logs, files

| Item | Location |
|---|---|
| Configuration | `C:\ProgramData\OpenAV\config\service.toml`. Change it with the app's Settings (UAC prompt) or `av-cli service set-config <file>`; a manual edit is reported as tampering. |
| Event log | `C:\ProgramData\OpenAV\log\` (hash-chained). Check it with `av-cli tlog verify`. Windows Event Viewer → Application → source OpenAV gets the alarms too. |
| Vault (quarantine) | `C:\ProgramData\OpenAV\quarantine\`, encrypted. Restore or delete from the app (Vault) or with `av-cli quarantine`. |
| Guard backups and incidents | `C:\ProgramData\OpenAV\guard\` |

## 5. Optional: the kernel minifilter (test-signing only)

The minifilter (pre-execution blocking, handle protection) is test-signed with a throw-away
certificate, so Windows loads it only in **test-signing mode**. This lowers the machine's
security: use a test computer only.

1. Turn on test-signing mode (`bcdedit /set testsigning on`, then reboot) and build the driver
   package (`docs/VM_SETUP.md` §5: WDK + LLVM, `cd driver && cargo build --release`, then the
   packaging and signing of the CI `driver` job). Alternatively, download the `openav-driver`
   artifact of a green CI run.
2. Install with `install.ps1 -Driver <package folder>`, adding `-Enforce` to block, not only audit.
3. Driver Verifier (`verifier /standard /driver openav.sys`, then a reboot) is the one Phase 10
   check that is still open (D-268).

## 5b. Optional: local sandbox analysis

Two opt-in ways to run a suspicious file in isolation on this PC (`docs/WSB_PLAN.md`); both
need Windows 10/11 Pro, Enterprise or Education and a consent you grant first
(`av-cli consent --config <cfg> grant <scope> --accept`):

- **Windows Sandbox** (quick): enable it once with
  `Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All` and
  restart; then `av-cli detonate --sandbox windows --config <cfg> <file>` (scope
  `local-sandbox`). The manual test is `docs/WSB_PLAN.md` §6.
- **Local CAPE VM** (thorough, 1.5–3 hours of setup): follow
  `tools\windows\cape-vm\README.md`; it ends with a configuration for
  `av-cli detonate --config <cfg> <file>` (scope `cape-upload`). `install.ps1` copies the
  scripts to `C:\Program Files\OpenAV\cape-vm\`, and the app runs them from Settings → Remote
  analysis → Local CAPE VM (each step through UAC). The VM size follows the PC: **Balanced**
  (default) takes about a third of the RAM plus 5 points and a matching share of the logical
  processors, **Max** about 60 % of the RAM and all logical processors but one; the PC always keeps
  at least 4 GB, and the VM gets at least 3 GB (a PC below about 7 GB is refused). Below 8 GB for
  the VM the scripts warn and continue (slower analysis; a Windows 10 analysis guest fits better
  than Windows 11). Resize any time with the app's Resize or `08-resize.ps1`. You supply the
  Ubuntu ISO and the Windows ISO and licence for the analysis guest (Microsoft's evaluation edition
  works); nothing is downloaded or bundled for you.

Administrator actions in the app (UAC) run only from the installed copy in
`C:\Program Files\OpenAV`; started from `dist\` or a build folder, the app refuses them (D-327).

`av-cli detonate --config <cfg> --preflight [--sandbox windows]` says whether a backend can run
and why not.

## 6. Uninstall

Elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File tools\windows\uninstall.ps1            # keeps C:\ProgramData\OpenAV
powershell -ExecutionPolicy Bypass -File tools\windows\uninstall.ps1 -RemoveData
```

The service refuses to be stopped without authorisation (self-protection), so the script runs
`av-cli service authorise-stop` first. It also removes the app's Run value, the AMSI provider
registration and the driver (from the package `install.ps1` recorded in
`C:\Program Files\OpenAV\driver-package`; for a driver installed another way, add
`-Driver <package>`). Its log goes to `%TEMP%\openav-uninstall-<time>.log`; running it again is
harmless.
The local CAPE VM, if you set one up, is not removed: delete the VM and its disk in Hyper-V
Manager, the switch (`Remove-VMSwitch OpenAV-CAPE-Internal`) and
`%LOCALAPPDATA%\OpenAV\cape-vm` (`tools\windows\cape-vm\README.md`, "Start over").

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `install failed: ... location` | The programs are not in an administrator-only folder; use `install.ps1`, which copies them to Program Files. |
| The app says "Can't reach the service" | Run `sc query OpenAV`. If it is stopped, check the Event Viewer source OpenAV and `C:\ProgramData\OpenAV\log`. The watchdog restarts a killed service within seconds. |
| The build fails at the link step | The Visual Studio C++ workload or the Windows SDK is missing (section 1). |
| `av-desktop.exe` shows a blank window | Install the WebView2 Runtime. |
| Very slow first full scan | Every file passes every layer (YARA, PE analysis, ML, emulation, Authenticode); later scans use the verdict cache. |

## 8. Full test installation in one step (`install-full.ps1`)

For a dedicated **test computer** only. One script installs everything:
- the service and the watchdog;
- real-time protection, the ransomware guard and the network monitor;
- the desktop app;
- the **test-signed kernel minifilter** in enforce mode;
- the **disk upper filter** `openavdisk.sys` in enforce mode (refuses user-mode writes to the
  first MiB of every disk: MBR, GPT, boot sectors);
- the **early-launch driver** `openavelam.sys`, so the service runs as an anti-malware
  protected process (not even an administrator can kill it; it stops only through the
  authorised stop);
- the AMSI provider (script scanning);
- the simulators for `docs/END_USER_TESTS.md`.

**Before you start (once):**

| What | How |
|---|---|
| Everything from section 1 | Visual Studio Build Tools (C++), Rust, Git |
| Secure Boot **off** | In the computer's firmware setup (UEFI/BIOS, usually Del/F2 at power-on): Security or Boot → Secure Boot → Disabled. Windows loads a test-signed driver only with Secure Boot off. If BitLocker is on, keep the recovery key at hand. |
| Windows Driver Kit (WDK) | <https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk>: the WDK that matches the installed Windows SDK (Windows 11, 26100). With `-DriverPackage` (the `openav-driver` artifact of a green CI run) the minifilter and the disk filter come from the artifact, but the early-launch driver is still built here: its certificate must match this computer's `av-service.exe`. Without the WDK the service is installed unprotected (a warning says so). |
| LLVM (`libclang`) | `winget install LLVM.LLVM`, or the installer from <https://github.com/llvm/llvm-project/releases> into `C:\Program Files\LLVM`. The driver build needs it for its bindings. Not needed with `-DriverPackage`. |

**Run (elevated PowerShell, in the repository folder):**

```powershell
powershell -ExecutionPolicy Bypass -File tools\windows\install-full.ps1
```

1. The first run turns test-signing mode on (`bcdedit /set testsigning on`; BitLocker is suspended
   for one restart) and asks you to restart. Restart, then run the same command again.
2. The second run:
   - builds the programs (20–40 minutes the first time) and the three drivers;
   - signs the minifilter and the disk filter with a fresh throw-away test certificate, and the
     early-launch driver and `av-service.exe` with a second one (the private keys are deleted
     after signing);
   - installs everything and registers script scanning;
   - prints the service and driver status.
   Afterwards, a "Test Mode" watermark shows on the desktop.
3. **Restart Windows once more:** the disk filter and the early-launch driver load at boot.

**Options:**
- `-AuditOnly`: the minifilter and the disk filter only record, they do not block.
- `-Passive`: no automatic response.
- `-DriverPackage <folder>`: use a ready driver package instead of building one.

**Uninstall:**
1. `tools\windows\uninstall.ps1` (the services, the AMSI registration and the drivers; the disk
   filter leaves the disk class's filter list first). Restart once afterwards.
2. When you are done testing, `bcdedit /set testsigning off` and Secure Boot on again.

Running `install-full.ps1` again upgrades the installation in place and replaces the drivers.
