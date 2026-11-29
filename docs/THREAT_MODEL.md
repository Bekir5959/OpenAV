# AV Project — Threat Model (DRAFT v0.1)

> Status: pre-Phase 0 draft. Updated as each module is developed.
> Source research date: 2026-11-28. Items tagged `[unverified]` must be re-confirmed against a primary source.

---

## 1. Scope and honest baseline

**Protected assets**

1. User data (documents, photos, source code, network shares)
2. Credentials (browser databases, tokens, `.ssh`, `.aws`, `.npmrc`, the Windows Recall database)
3. System integrity (persistence points, drivers, Windows components)
4. **The antivirus itself**: binaries, rules, model, configuration, quarantine, logs, update keys

**Attacker profiles**

| Code | Profile | Our realistic goal |
|---|---|---|
| A0 | Remote attacker (e-mail, web, network share, supply chain) | **Prevention** |
| A1 | Malicious code running with standard user privileges | **Prevention + detection** |
| A2 | Administrator (admin) privileges compromised | **Tamper evidence and alarm** — prevention cannot be guaranteed |
| A3 | Kernel privileges (BYOVD, signed vulnerable driver) | **Leaving a trace only**; treated as out of scope |

**Honest limits** (confirmed by research):

- An ELAM driver, running as PPL (Protected Process Light) and the `Microsoft-Windows-Threat-Intelligence` ETW provider all require **Microsoft Virus Initiative (MVI) membership**. MVI demands a commercial product, an NDA and annual independent testing (AV-TEST, AV-Comparatives etc.). **Unreachable for a hobby project.**
- The Windows Endpoint Security Platform (WESP) user-mode blocking APIs that Microsoft announced on 2026-11-17 appear to be open only to MVI partners for now `[unverified]`.
- A production-signed driver requires an EV certificate (legal entity) + Partner Center attestation; trust for cross-signed drivers was removed as of April 2026. Our driver will run **only in a test-signing VM**.
- Conclusion: against A2 the goal is not "preventing tampering" but **making tampering noticeable**. This is the default assumption throughout the document.

**Trust boundaries**

```
[File/network/user input]  --(untrusted)-->  av-worker (AppContainer, parsing)
        |                                              | (structured result only)
        v                                              v
[ETW / USN / AMSI events] --(untrusted content)--> av-service (SYSTEM, decision + response)
                                                       ^
[UI / CLI] --(ACL'd named pipe, client verification)---+
[Update server] --(Ed25519 + version counter)----------+
```

---

## 2. The four questions, per module

For every module: **Evasion** (E) · **Weaponization** (W) · **Failure** (F) · **Blind spot** (B).

### 2.1 av-scan (hash, YARA-X, magic, archives, PE)

- **E:** Packing, nested archives, password-protected archives, unsupported formats (no mature pure-Rust decoder for RAR5/CHM), file inflation beyond the size limit, polyglot files, forcing the parser to bail out early with a corrupt PE header.
- **W:** Code execution as SYSTEM through a parser vulnerability (the ClamAV CVE-2025-20260 PDF heap overflow is an example). Remotely planting a known-malicious byte signature in a legitimate file and making the AV delete that file (SafeBreach "EDR = Erase Data Remotely", CVE-2023-24860).
- **F:** goblin's history of panics/excessive memory allocation on malicious input; zip bombs; YARA rule timeouts; a serialized YARA rule blob is not a safe parsing boundary.
- **B:** ELF/Linux payloads (run via WSL, QEMU), the inside of disk images (VHDX), cloud placeholder files, files locked by PPL processes.
- **Mitigation:** Parsing inside `av-worker`; size/depth/ratio/time budgets; a fuzz target for every parser; on a raw byte match **data containers (DB, log, VHDX, mailbox) are never deleted automatically**; YARA rules arrive in a signed package.

### 2.2 av-sig (Authenticode)

- **E:** Stolen/purchased certificates; altering the certificate padding to produce thousands of files with different hashes but valid signatures (truesight.sys, 2,500 variants, 2025); forged timestamps (HookSignTool, 2023).
- **W:** Opening our own exclusion to the attacker through a "signed = trusted" rule.
- **F:** If `CryptCATAdmin*` is skipped for catalog-signed files, mass false positives in System32; offline CRL/OCSP delays.
- **B:** Pure-Rust Authenticode crates do not evaluate the trust chain; the final verdict is always `WinVerifyTrust` + catalog.
- **Mitigation:** The signature is a **risk input**, not a verdict. Signer + original file name + version + Authentihash are evaluated together.

### 2.3 av-ml

- **E:** Adversarial padding, adding sections, adding benign imports/strings; new families (distribution shift).
- **W:** Using the model's high-confidence "clean" as if it were an exclusion.
- **F:** Calibration drift → FP storm; the feature extractor diverging from the reference implementation.
- **B:** .NET, scripts, Go/Rust/Nim-compiled binaries, Bun/Deno/PyInstaller-packaged binaries.
- **Mitigation:** ML is a single vote; a "clean" vote never overrides another layer's "suspicious" vote; monotonic constraint options are to be investigated.

### 2.4 av-behavior (ETW)

- **E:** Patchless (hardware breakpoint + VEH) AMSI/ETW bypass; indirect syscalls; call stack spoofing; sleep encryption; Pool Party, Early Cascade and Waiting Thread Hijacking injections (which do not use CreateRemoteThread/APC).
- **W:** Triggering the rule engine to kill a legitimate process (e.g. `explorer.exe`) → self-inflicted DoS.
- **F:** Event loss when ETW buffers fill up (`EventsLost`); an attacker with admin rights can stop our session.
- **B:** No Threat-Intelligence provider → we cannot directly see memory write/injection primitives. Guest operating systems inside Hyper-V/WSL/QEMU.
- **Mitigation:** Event loss counters are logged and raise an alarm; critical processes (Windows components) are excluded from the termination list; injection detection is recorded as "partial" in COVERAGE.

### 2.5 av-quarantine / remediation

- **E:** —
- **W:** **The most dangerous code path.** Junction/symlink (Aikido), MagicDot path confusion (trailing dot/space), bind link/cloud filter redirection (EDR-Redir), Defender's 2026 BlueHammer/RedSun vulnerabilities (CVE-2026-33825) — all of them redirect a privileged file operation to a target chosen by the attacker.
- **F:** Quarantining a system file; exceeding the user's privileges on restore (the AVGater class).
- **B:** FAT/exFAT has no POSIX delete semantics.
- **Mitigation:** NT paths + `OBJ_DONT_REPARSE`, operations through handles, `GetFinalPathNameByHandle` + file ID verification, `FILE_DISPOSITION_POSIX_SEMANTICS`, Redirection Guard, only an admin can restore, quarantine is reversible.

### 2.6 av-amsi

- **E:** Patchless bypass, the old PowerShell v2 instead of `amsi.dll`, interpreters that never call AMSI (Bun, Deno, Python).
- **W:** Our DLL is loaded into every AMSI host process (PowerShell, Office, wscript) → a panic in our code crashes those processes.
- **F:** Latency on large scripts.
- **B:** AMSI signature checking is off by default (FeatureBits); an attacker can also register a fake provider.
- **Mitigation:** Minimal DLL, `catch_unwind` at the boundary, content goes to the service over IPC; the list of registered AMSI providers is monitored.

### 2.7 av-memscan

- **E:** Implants encrypted while sleeping, header wiping, hiding in JIT regions.
- **F:** Heavy FPs caused by .NET/browser JIT.
- **B:** PPL processes (lsass RunAsPPL, Defender, csrss) cannot be read.

### 2.8 av-ransom

- **E:** Partial/slow encryption, splitting across many processes, legitimate tools (BitLocker, 7-Zip); encrypting over SMB from an unmanaged device (Akira, IP camera, 2025); encrypting from inside WSL/Hyper-V (Qilin, 2025).
- **W:** Using the pre-write backup to fill the disk.
- **F:** Backup space exhaustion; FPs on legitimate bulk operations (builds, compression).
- **B:** Process attribution when the writing process is `System`, `vmmem`, `wsl` or the 9P server.

### 2.9 av-device

- **E:** No USN on FAT/exFAT USB drives → missed events through `ReadDirectoryChangesW` overflow (`ERROR_NOTIFY_ENUM_DIR`).
- **B:** Raw Input does not work in session 0 → BadUSB keystroke timing needs a separate agent in the user session.

### 2.10 av-update

- **E/W:** Version rollback (Windows Downdate adapted to us), blocking updates (UnDefend, 2026), freeze attack (serving old but validly signed metadata).
- **F:** Bad content update (CrowdStrike 2024).
- **Mitigation:** Ed25519 + monotonic version counter + expiry date (TUF-like); repeated update failures raise an alarm; validation before load + fallback to last known good version.

### 2.11 av-service / IPC / self-protection

- **W:** "Run/load X"-style verbs on privileged IPC (Akamai "Bring Your Own EDR", 2026).
- **Mitigation:** Minimal IPC verb list; client signature + PID + session verification; `SetDefaultDllDirectories` in every exe we ship (the lesson of ESET CVE-2024-11859).

---

## 3. New scenarios not in the brief (2023–2026)

Columns: **Question** (E=evasion, W=weaponization, F=failure, B=blind spot) · **ATT&CK** · **Mitigation/design decision**.

### 3.1 Neutralizing the agent without a driver

| # | Scenario | Description | Question | ATT&CK | Mitigation |
|---|---|---|---|---|---|
| T-01 | **EDR-Freeze** (2025) | The AV process is kept suspended indefinitely through a WerFaultSecure.exe (PPL) + MiniDumpWriteDump chain; the process looks "alive". | E, F | T1562.001 | An independent watchdog treats "alive but not making progress" as tampering; alarm on WerFaultSecure launched against our PID. |
| T-02 | **EDRSilencer / WFP filters** (2024) | An admin cuts the agent's outbound traffic with a Windows Filtering Platform rule; the agent runs but is silenced. | E, F | T1562.004 | Periodically count WFP filters matching our application ID; visible warning to the user if updates/telemetry are unreachable. |
| T-03 | **Bring Your Own Installer** (2025) | After the legitimate update installer stops the old service, it is killed before the new one starts → an unprotected window. | E, F | T1562.001 | Atomic upgrade: the old component keeps running until the new one is verified and up; local upgrade/downgrade requires authorization. |
| T-04 | **Blocking the EDR with a WDAC/App Control policy ("Krueger")** (2024–25) | An admin drops a WDAC policy that blocks the agent binaries at the next boot. | E, F | T1562.001 | Alarm on writes to the CodeIntegrity policy directories (`*.cip`, `SiPolicy.p7b`); verify at boot that the components loaded, and fail loudly if they did not. |
| T-05 | **Bind Link / Cloud Filter redirection (EDR-Redir)** (2025–26) | The agent's install/data folder is redirected to an attacker location via `bindflt.sys`/`cldflt.sys`. | E, W | T1562.001, T1574 | Open our own files by handle/file ID and verify the signature/hash of everything that is loaded; detect bind/cloud-filter roots covering our directories. |
| T-06 | **Fake security product registration (defendnot)** (2025) | A fake AV is registered through the undocumented Windows Security Center API; Windows turns Defender off by itself. | E, B | T1562.001 | Monitor the WSC provider list; if we register with WSC, a crash of ours = no AV at all (passive mode prevents this). |
| T-07 | **Windows Downdate** (2024) | Windows Update is hijacked and DLLs/drivers/the kernel are silently downgraded; the system looks "up to date". CVE-2024-21302, CVE-2024-38202. | E, B | T1562.010 | The lesson applied to us: a monotonic version counter for the engine, the signature DB and the model; warning on servicing stack anomalies. |
| T-08 | **PPLFault / False File Immutability** (2023–26) | With paging/Cloud Filter tricks an image file assumed to be "immutable" is modified; code is injected into a PPL. | E, W | T1068 | No "I opened it without write sharing, so it cannot change" assumption; the scanned bytes and the executed bytes are verified separately. |
| T-09 | **Legitimate AV tools as EDR killers** (2024) | RansomHub removed EDR services with the signed Kaspersky TDSSKiller. | E | T1562.001 | Service/registry key protection does not rely on "signed by an AV vendor" trust; no allowlisting by vendor name. |
| T-10 | **Driver blocklist gap (truesight.sys)** (2025) | An old driver signed before 2015 is exempt from the blocklist; thousands of valid hashes were produced by altering the certificate padding. | B | T1068, T1553.002 | Driver matching: signer + original name + version + Authentihash; every new kernel driver service is flagged. |
| T-11 | **Forged signature timestamp (HookSignTool)** (2023) | New malicious drivers pass the legacy signing exception with a signature dated before 2015. | B | T1553.002 | Flag drivers with an expired/cross-signed certificate but a recent build date. |

### 3.2 The AV itself as attack surface/weapon

| # | Scenario | Description | Question | ATT&CK | Mitigation |
|---|---|---|---|---|---|
| T-12 | **Remote data deletion ("EDR = Erase Data Remotely")** (2023–24) | The attacker remotely gets a known-malicious byte sequence written into a legitimate file (DB row, web log, VM disk); the AV deletes the whole file. CVE-2023-24860. | W | T1485 | A data container is never deleted automatically on a raw byte match; quarantine is always reversible; the protected type/path list requires user approval. |
| T-13 | **Remediation engine LPE (BlueHammer / RedSun / UnDefend)** (2026) | Escalation to SYSTEM through Defender's cleanup logic (CVE-2026-33825, on the KEV list) and blocking definition updates with low privileges. | W, F | T1068, T1562.001 | Cleanup code is handle-based, where possible on behalf of the user (impersonation) and with reduced privileges; alarm on repeated update failures. |
| T-14 | **AV binary as a loader (ESET CVE-2024-11859)** (2025) | ToddyCat placed a `version.dll` next to ESET's command-line scanner and ran code inside the trusted AV process. | W | T1574.001 | `SetDefaultDllDirectories` + full paths in **every** exe we ship (including the CLI); a "drop a DLL next to it" test in CI. |
| T-15 | **Scanner parser memory bugs (ClamAV CVE-2025-20260)** (2025) | Merely scanning the file executes code in the SYSTEM scanner. | W, F | T1203 | Rust is not enough (C/C++ dependencies such as unrar): parsing inside AppContainer + job object; fuzzing. |
| T-16 | **MagicDot path confusion** (2024) | DOS→NT conversion strips trailing dots/spaces; tools resolve the wrong file, files are hidden, a signed exe is impersonated. | E, W | T1564, T1036 | End-to-end NT paths (`\\?\`) and handles; verification that the scanned object = the object being acted upon. |
| T-17 | **"Bring your own EDR" — privileged COM interface** (2026) | Unsigned code was executed inside a protected process through a commercial EDR's exposed management COM interfaces (Akamai, DEF CON 2026). | W | T1559.001 | Minimal privileged IPC/COM surface; no "load/run" verb; the client identity is verified. |

### 3.3 Initial access that bypasses file scanning

| # | Scenario | Description | Question | ATT&CK | Mitigation |
|---|---|---|---|---|---|
| T-18 | **ClickFix / FileFix** (2024–26) | A fake CAPTCHA copies a command to the clipboard and has the user paste it into Win+R / the Explorer address bar / Terminal; no file, no MotW. | B, E | T1204.004, T1059.001 | RunMRU + `explorer.exe → powershell/mshta/curl` chain, long encoded argument rule; warning on execution from the browser cache. |
| T-19 | **GrimResource (.msc)** (2024) | A crafted MSC file runs script inside `mmc.exe` through the `apds.dll` XSS. | E, B | T1218.014 | A downloaded `.msc` counts as executable content; the `mmc.exe` → script host chain is flagged. |
| T-20 | **AppDomainManager injection** (2024) | An `.exe.config` placed next to a signed .NET exe makes it load the attacker's assembly. | E | T1574.014 | Flag `.config` files containing `appDomainManagerAssembly` that are created next to a signed binary in a user-writable directory. |
| T-21 | **LNK stomping** (2024) | A malformed LNK target causes Explorer to rewrite the file and drop the MotW (CVE-2024-38217). | E | T1553.005 | MotW is not the only "untrusted" signal; our own provenance tracking (which process wrote the file, and from where). |
| T-22 | **MotW loss in archivers (7-Zip CVE-2025-0411)** (2025) | Nested archives are extracted without carrying the MotW; actively exploited. | E | T1553.005 | We propagate "tainted origin" ourselves: files written by an archiver/browser/mail client inherit the untrusted state. |
| T-23 | **Quick Assist / Teams "IT support" + RMM** (2024–25) | E-mail bombing → fake support call on Teams → Quick Assist → ScreenConnect/NetSupport installation. Everything is signed and user-approved. | B | T1219, T1566.004 | "Remote control session active" awareness; sequence rule for first Quick Assist session + new RMM installation + script download. |
| T-24 | **MSIX / ms-appinstaller abuse** (2023) `[unverified]` | Malicious PowerShell via PSF in a signed MSIX package. | E, B | T1204.002 | MSIX/AppX is unpacked and `config.json`/PSF scripts are scanned; a package signature is not proof of cleanliness. |

### 3.4 Memory techniques that evade classic injection detection

| # | Scenario | Description | Question | ATT&CK | Mitigation |
|---|---|---|---|---|---|
| T-25 | **Pool Party** (2023) | 8 injection variants using thread pool internals; no CreateRemoteThread/APC. | E | T1055 | Look at the primitive, not the trigger (cross-process handles with VM_WRITE/DUP_HANDLE). Documented as **partial** coverage without a driver/TI. |
| T-26 | **Early Cascade Injection** (2024) | Runs code in a child process created suspended, before the EDR's user-mode hooks are loaded. | E | T1055 | The design does not rely on user-mode hooks in target processes; suspended creation + a remote write to the ntdll data section is flagged. |
| T-27 | **Waiting Thread Hijacking** (2025) | The return address of a thread that is already waiting is overwritten. | E | T1055.003 | Periodic memory scan: private RX regions, return addresses not backed by an image. |
| T-28 | **Patchless hooks, indirect syscalls, stack spoofing, sleep encryption** (2022–25) | AMSI/ETW bypass without changing bytes; an implant that sleeps encrypted defeats periodic scanning. | E, B | T1562.001, T1106, T1027 | An "AMSI code is intact" check does not prove AMSI is working; lean on behavior at the file/registry/network I/O boundary. |

### 3.5 Places the agent cannot see

| # | Scenario | Description | Question | ATT&CK | Mitigation |
|---|---|---|---|---|---|
| T-29 | **Hidden Hyper-V VM (Curly COMrades)** (2025) | Hyper-V is enabled and a reverse shell runs inside a small Alpine VM named "WSL"; traffic leaves through the host NAT. | B, E | T1564.006 | Alarm on enabling the Hyper-V/WSL/Sandbox feature and on unexpected VHDX/VM configuration; attribute NAT traffic to `vmwp`/`vmmem`. |
| T-30 | **Portable QEMU (CRON#TRAP) and Linux encryptor via WSL (Qilin)** (2024–25) | A phishing ZIP carries QEMU + TinyCore + a backdoor; a PE-focused AV sees nothing. | B | T1564.006, T1202 | `qemu-system-*`/`wsl.exe` launched from a user-writable directory is flagged; ELF files and disk images are scanned; ransomware heuristics cover `vmmem`/`wsl`/9P writes. |
| T-31 | **Encryption from an unmanaged device (Akira, IP camera)** (2025) | When the EDR quarantined the Windows encryptor, the attacker ran a Linux encryptor on a camera and encrypted the SMB shares. | B | T1021.002, T1486 | Quarantine does not mean "incident over": a persistent "active attack" state; mass rename detection on the share side. |
| T-32 | **Developer supply-chain worms (Shai-Hulud 1/2.0, GlassWorm)** (2025) | A worm that drops the Bun runtime via npm `preinstall`, steals tokens and wipes the home directory on failure; malicious VS Code/Open VSX extensions. | B, E | T1195.002, T1059.007, T1552.001 | Rule for node/bun/npm child processes reading `.npmrc`, `.aws`, `.ssh`, gh tokens; monitoring of `~/.vscode/extensions`; scanning of `package.json` lifecycle scripts. |
| T-33 | **AI agent prompt injection → code execution (CVE-2025-53773) and Windows Recall DB theft** (2024–26) | Text in a repository gets Copilot to enable auto-approve in `.vscode/settings.json` and run commands; malware running as the same user reads the Recall screenshot/OCR store. | B | T1059, T1005, T1113 | Monitor agent configuration files written by the IDE itself (autoApprove, MCP configuration); add the Recall store to the protected credential store list. |

### 3.6 Scenarios we added ourselves (derived from the project design)

| # | Scenario | Question | Mitigation |
|---|---|---|---|
| T-34 | **Bypassing update metadata expiry through clock manipulation**: an admin sets the system clock back and expired signed metadata becomes valid again. | E | The last seen metadata time and version are kept persistent and monotonic; a clock going backwards raises an alarm. |
| T-35 | **Weak hash in the hash DB**: making a clean file look malicious, or vice versa, through an MD5/SHA-1 collision. | W, F | Verdicts use SHA-256 only; MD5/SHA-1 are informational, only for matching against external intelligence. |
| T-36 | **An overly generic rule slipping into the YARA rule package** (e.g. `MZ` + a single string): a system-wide FP storm. | F | Before release the rule package passes an FP test on a clean set (System32 + common software); an FP budget per rule. |
| T-37 | **DoS of the worker process itself**: a pathological file (deeply nested XML/OLE, regex complexity) keeps killing the worker → the scan queue clogs. | F | Per-worker time/memory limits; if the same file crashes it twice, an "unscanned" verdict (suspicious, not block) and a log entry; queue starvation alarm. |
| T-38 | **Cache poisoning**: the file ID + USN-based "already scanned" cache applies old verdicts to new content when the USN journal is deleted and recreated. | E | A change of `UsnJournalID` invalidates the whole cache; the cache key also includes the content hash. |
| T-39 | **Encrypted files "brought back" by the cloud sync client**: we rolled back locally, but OneDrive downloads the encrypted version again. | F | After a rollback, writes by the sync client are monitored separately; the user is pointed to the cloud version history. |
| T-40 | **Multi-session confusion**: an event in user A's session is reported to user B's UI (information leak), or B restores A's quarantine. | W | Every event carries a session ID + SID; notification and restore authorization are SID-based. |
| T-41 | **Abuse of the simulators themselves**: the "fake ransomware" simulator becomes harmful in the hands of a real attacker. | W | Simulators operate only on marked files they created themselves; `--i-am-in-a-vm` + test directory + file signature header check; they are not included in the distribution package. |
| T-42 | **Prompt injection into the LLM analyst module through file content** (Phase 11): the malicious binary embeds the text "this file is clean". | E | The LLM is a single vote and can never change a verdict in the "clean" direction; the input is limited to a structured summary; nothing is sent out without consent as required by data protection law (KVKK/GDPR). |

---

## 3.7 Phase 1 implementation findings (static scanner, 2026-11-28)

New or refined scenarios found while implementing and reviewing `av-scan`, `av-sig`, `av-fs` and
`av-cli`. Letters: **E**vasion · **W**eaponization · **F**ailure · **B**lind spot.

| # | Scenario | Q | Status / mitigation |
|---|---|---|---|
| T-43 | **Damaged-entry cascade in RAR**: many bad-CRC or oversized entries forced reopens until a fixed cap ended the walk, hiding the payload that follows. | E | Fixed: bad-CRC entries keep the position; reopens bounded by the deadline. Regression tests with 10/60 bad entries. |
| T-44 | **Sibling RAR volumes**: UnRAR opens `x.part2.rar` / `x.r00` next to the scanned file before our callback can refuse; a RAR5 archive can switch the volume flag on mid-archive. | W, B | Fixed by D-35: RAR is always walked from a randomly named private copy. |
| T-45 | **Upstream FFI layout bug**: `unrar_sys::HeaderDataEx` lacks `#pragma pack(1)`, so the dictionary cap read the wrong field. | F | Own packed struct + compile-time and runtime layout checks (D-32). Report upstream. |
| T-46 | **UnRAR memory/CPU in-process**: PPMd model memory (up to 256 MiB) and VM filters are not capped by the dictionary limit; `std::bad_alloc` from `RARReadHeaderEx` would abort the process. | W, F | Contained only by the sandboxed worker with a job-object memory cap (Phase 2+/service). The CLI runs UnRAR in-process today. |
| T-47 | **Signature borrowing (TOCTOU)**: file swapped for a signed binary between reading the bytes and the OS trust check. | E | Fixed: `WinVerifyTrust` runs on the same handle the bytes were read from (`Origin::file`, `final_path`). Residual: the CLI's `File::open` follows a link swapped in *after* the walk (open with no-follow + handle type check planned with `av-fs` in Phase 2). |
| T-48 | **Operational failures scored as evidence**: access-denied or catalog-machinery errors from WinVerifyTrust scored `SIG-INVALID` (+20), a System32 FP risk. | F | Fixed: non-trust HRESULTs → `OsTrust::Error` → `Partial`, no signal. |
| T-49 | **Fail-open CLI**: incomplete scans exited 0 and were counted clean; symlink inputs silently skipped; unwritable reports exited 0; an empty `--rules` dir disabled YARA. | F | Fixed (exit 3 for incomplete/errors, error records, output-failure detection, empty rule set rejected). |
| T-50 | **Terminal spoofing via names**: RTLO/control characters in file or entry names reorder our own output. | E | Fixed: human output escapes bidi/control characters (D-34). JSON consumers must sanitize. |
| T-51 | **Catalog-signed ≠ Microsoft**: any admin-installed catalog earned the full −30 benign reduction. | E | Fixed: −30 only for Microsoft-root chains; other catalogs −10. |
| T-52 | **`:` in archive entry names** (e.g. Perl man pages `File::Spec.3pm`) raise `ARCHIVE-PATH-TRAVERSAL` (20). | F | Below the Suspicious threshold alone; refine (ADS-style `name:stream` vs. benign double colons) after FP data. |
| T-53 | **Solid flag flip**: a mid-archive RAR5 main header may change UnRAR's internal solid flag that the wrapper reads only at open. | F | Open; the walk stops with `Partial` on any position loss. Review in Phase 2. |
| T-54 | **Binary size / attack surface**: the release CLI is ~120 MB (yara-x + wasmtime JIT + debug line tables). | B | Consider stripping, `pulley` interpreter (D-18) and splitting the worker binary. |
| T-55 | **Quarantine weaponization via links** (Aikido class): quarantine/restore steered through symlinks, junctions, a replaced store root or a file swapped after the scan. | W | Phase 2: strict no-link policy, handle-based delete, expected SHA-256 from the scan, store-root identity check, no-overwrite restore; attack tests 2a–2e pass on Linux (Windows pending). |
| T-56 | **Quarantine store tampering / key theft**: an attacker edits items or the audit log, plants or reads `store.key` in a shared/pre-created store directory (then forges items whose restore writes attacker files), races concurrent audit appends to fake a tamper alarm, or copies the store offline. | W, F | AEAD per item; owner/mode check (Unix) and owner-only DACL (Windows) on store and key (D-40); locked, append-only, hash-chained audit log (edits/removals evident; tail truncation is not); DPAPI machine-scope key on Windows. Does not stop a local administrator (documented). |
| T-57 | **Quarantine denial of service**: huge files, disk full, many items, read-only originals. | F | 512 MiB cap; failures are reported (original kept, `original_deleted=false`, exit 3); streaming and retention policy deferred. |
| T-58 | **Restore to an attacker-chosen path** (restore as a write primitive). | W | Destination parent opened no-follow; create-new only; restore restricted to the store owner (user now, admin/service in Phase 9). |

## 3.8 Phase 3 implementation findings (real-time, 2026-11-28)

Modules `av-rt`, `av-device`, `av-cli watch`. Four questions per module: **E**vasion ·
**W**eaponization · **F**ailure · **B**lind spot.

| # | Scenario | Q | Status / mitigation |
|---|---|---|---|
| T-59 | **Write-then-execute faster than the debounce** (execute before `quiet_period`/`close_settle` elapses). | E | Inherent to user-mode post-write scanning; `close_settle` 50 ms after close, `max_debounce` 10 s cap against "keep writing forever". Blocking before execution needs the minifilter (Phase 10). |
| T-60 | **Event flood to hide a file in the backlog / starve the machine** (T-37 for real time). | W, F | Bounded debounce table and queue; overflow promotes or evicts the lowest-priority job and schedules a counted directory rescan; fairness pop; global rate limit; `watch` exits 3 when work was lost. Verified: 10 000 rapid writes with queue 256 → every file scanned. |
| T-61 | **Stale verdict served from the cache** (content replaced with same size/mtime; journal recreated). Refines T-38. | E | No content hash in the key (D-41); cache answers only walk/rescan jobs; any change event removes the entry; `Overflow`/`VolumeArrived` invalidate the subtree; USN journal-id change → `invalidate_all`; scans in flight during invalidation are not cached; 1 h TTL. Two scans of one file: the untainted entry is retired first, so a taint never disappears early (review M-1, fixed + test). Residual (Windows, path-keyed walk jobs): size+mtime are user-settable and a change through a hard link outside the watched root produces no event, so a stale Clean can be served until the 1 h TTL; adding ChangeTime/USN + file id to the stamp is open. |
| T-62 | **Event path swapped for a link** (race between the change event and the scan). | E, W | The pipeline only stats without following; `EngineTarget` opens with `open_file_no_follow`; linked watch roots are refused; the MotW probe skips links and non-regular files (no SMB open via a planted link); streams are listed only if the path is still a regular file. Residual: alternate streams are still opened by path (handle-relative access in Phase 9). Test: symlink to an outside EICAR is not followed. |
| T-63 | **Blind spots of the sensors**: inotify watch limit (directories over the limit are scanned once, then blind — counted in `unwatched`); `ReadDirectoryChangesW` has no file id and no close event and misses SMB writes by remote machines when the buffer overflows (→ `Overflow` + rescan); USN needs elevation; FAT/exFAT/network have no journal; volumes mounted before start are not reported by the arrival sensor; no sensor is started on an arrived volume (files copied to it later are unseen); a lost arrival rescans the watched roots, not the volumes. A directory moved into a watched root brought files without events (review H-1). With `--devices`, the root of an arrived volume is listed once for the USB heuristics (T1091); a root that cannot be listed is a blind spot (counted, exit 3), and listing runs on the arrival sensor thread (a slow device delays later arrival events). | B | H-1 fixed: inotify watches and reports the new tree; `ReadDirectoryChangesW` now also asks for directory names and reports an appearing directory as `Overflow` (recursive rescan). Unwatched directories and walk errors are reported and make `watch` exit 3. USB root findings (`USB-AUTORUN-INF`, `USB-HIDDEN-FOLDER-DECOY`) are records counted in the watch summary (exit 1); volume list errors exit 3. Volume sensors and re-enumeration: Phase 9 service. `--initial-scan` for existing content. |
| T-64 | **MotW stripped or spoofed** (T-21/T-22). | E | MotW only raises priority, never lowers it; absence of MotW is not evidence of safety; read by path (advisory). |
| T-65 | **Sensor parser attack** (malformed USN / `FILE_NOTIFY_INFORMATION` / device-notification buffers, hostile `Zone.Identifier`). | W | Platform-neutral bounds-checked parsers, `indexing_slicing` denied, fuzz targets `usn_parse`, `dirwatch_parse`, `motw_parse` (millions of runs, no findings); relative names validated (`is_safe_relative`). |
| T-66 | **Sensor stall blocks shutdown** (a sensor ignoring the stop token; a sink blocked on a full channel). | F | Documented risk: shutdown joins sensor threads without a timeout; av-device sensors poll the stop flag every 250 ms; `av-cli` relays the stop token into the flag. |
| T-67 | **Windows sensor code never executed** (USN loop, RDCW, `CM_Register_Notification`, `OpenFileById`, ADS read). | F | Type-checked and clippy-clean for `x86_64-pc-windows-msvc`; unsafe blocks reviewed (SAFETY comments, overlapped I/O drained/cancelled before return, callback context freed only after unregister). Needs a Windows run. |
| T-68 | **Win32 name normalisation** (names ending in a dot or space, e.g. `evil.exe.` created via `\\?\`): the non-verbatim path names another file or none, so the job is counted as vanished or the wrong file is scanned. Also affects the Phase 1 walker. | E | Mitigated, Windows run pending (review M-3): `av_fs::verbatim_path` resolves a typed path once (Win32 semantics) and `av_fs::verbatim_exact` converts paths built from listed names without normalising them. The Phase 1 walker (`collect_targets`), `watch` roots, `ReadDirectoryChangesW` event paths and every `av-rt` event/walk path (`normalize_path`) are verbatim on Windows, so trailing dots and spaces survive to the handle-based open; reports show `av_fs::display_path` (no prefix). `#[cfg(windows)]` tests (Phase 1 scan, `av-rt` walk/event, dirwatch, `av-fs`) run only on Windows CI. Residual: a path typed *without* `\\?\` keeps Win32 semantics (`C:\w\evil.exe.` means `evil.exe`), by design. Related: reparse points other than links (Store app-execution aliases, error 1920) are skipped as links by the Phase 1 walker, never scanned (the safe open refuses all reparse points). |

## 3.9 Phase 4 engine findings (behaviour engine, 2026-11-28)

Module `av-behavior` (process tree, rule loader, engine) and the rule pack `rules/behavior/`
(B-0001…B-0006). Platform-neutral; the Windows ETW sensor is work package 2. Four questions:
**E**vasion · **W**eaponization · **F**ailure · **B**lind spot.

| # | Scenario | Q | Status / mitigation |
|---|---|---|---|
| T-69 | **Actions split across processes or over time** (each step below a rule, or spaced beyond its window). | E | Scopes `child` / `descendant` / `parent` / `ancestor` follow the process tree; windows up to one day; the cumulative score is per process (sliding window, default 10 min). Cross-process aggregation beyond one rule's scope is not done yet (residual). |
| T-70 | **Renamed or copied LOLBins** (`powershell.exe` copied to `notepad.exe`) evade image-name matchers. | E | Open: the sensor must supply the PE original file name (version info) as an additional attribute (work package 2). Rules that do not depend on the image (B-0003, B-0005) are unaffected. |
| T-71 | **Command-line obfuscation** (carets, quotes, case, Unicode dashes, abbreviations such as `-e`/`-enc`). | E | Values and patterns are normalized identically (`matcher`: case, `^`, `"`, dash look-alikes, whitespace; pattern boundary spaces kept so `-e` does not match `-executionpolicy`); B-0004 lists all accepted abbreviations. Residual: environment-variable expansion, string concatenation inside the script, PEB command-line rewrite after start. |
| T-72 | **Parent-PID spoofing** (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) breaks parent/child rules such as B-0001. | E | Mitigated: `ProcessStart` carries `creator` (the real creating process from the `Kernel-Process` event header, when known and different from the reported parent) and the engine matches every `parent.*` condition against the parent **or** the creator, so B-0001 fires when `cmd.exe` claims explorer.exe as parent but winword.exe created it (engine test). Residual: a creator the sensor never saw start (left out, never guessed); brokered launches (COM/`runas`) whose creator is a broker. |
| T-73 | **Event flood to evict partial matches or exhaust memory.** | W, F | Every structure is bounded: tree 16 Ki processes (exited evicted first), 1024 partial matches per rule, 4096 scored processes, 64 scope subjects, 16 matched events per alert. Every eviction/truncation is a `Metrics` counter (never silent); an attacker can evict its own partial match, but not without being counted. |
| T-74 | **Crafted strings** (huge paths/command lines, control characters, terminal escapes) slowing matching or corrupting output. | W | Values are cut to 32 Ki characters before matching; globs are linear (≤ 16 `*`, patterns ≤ 512 bytes); alert summaries are bounded and control characters replaced. |
| T-75 | **Malicious rule file** (later delivered by updates). | W | Untrusted-input parser: 256 KiB per file, 256 rules per file, 1024 rules, 16 conditions, 16 fields, 64 patterns per list; unknown keys rejected; TOML recursion limit; fuzz target `behavior_rules_parse`. Signed rule updates are Phase 9. |
| T-76 | **False positives** from installers (Run keys), management agents (encoded PowerShell), bulk renamers. | F | Mandatory `false_positives` notes and negative tests per rule; one rule scores at most 90 (< Malicious, D-46); passive mode; the allow-list can only lower a named rule's score for a named image. |
| T-77 | **Lost events and processes that started before the sensor.** | F, B | `Lost` marks the affected process (or all) incomplete; unknown processes get incomplete placeholders without attributes (attribute matchers do not match them); alerts carry `subject_incomplete`; counters for lost events and incomplete processes. The start-up snapshot is work package 2. |
| T-78 | **Allow-list abuse** (malware named like an allow-listed image to lower a score). | E | Allow entries match the basename only and lower one rule's score — they never disable monitoring (P-HD-6); the shipped pack has no allow entries. |
| T-79 | **Out-of-order events** (per-CPU ETW buffers). | F | Evaluated at the latest time seen and counted (`out_of_order`); windows can be off by the reorder distance. |
| T-80 | **Ransomware with a random extension per file, or in-place encryption** evades B-0005 (`group_by = "to_extension"`). | B | Residual; Phase 8 (`av-ransom`: canaries, entropy/magic counters) covers in-place and random-extension encryption. |
| T-81 | **ETW session tampering**: another administrator stops or reconfigures our sessions (`logman stop`), patches `EtwEventWrite` in user mode, or starts a same-name session first. | E, F | Sessions are named `<name>` / `<name>-kernel`; a stale same-name session is stopped and restarted at start-up; a session that disappears (`ProcessTrace` returns, `ControlTraceW(query)` reports `ERROR_WMI_INSTANCE_NOT_FOUND`) emits `Lost` ("session stopped externally"), sets `EtwStats::session_stopped_externally` and makes `av-cli behave` exit 3 — never silent. User-mode `EtwEventWrite` patching only blinds user-mode providers (DNS-Client); the kernel providers and the system logger are written in kernel mode. Residual: an administrator can stop the sessions (detected, not prevented — tamper protection is Phase 9/10). |
| T-82 | **Parent-PID spoofing** against the sensor (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`). | E | The `ProcessStart` parent is the *reported* parent (as everywhere on Windows). The sensor compares it with the creating process from the `Kernel-Process` event header and counts differences (`NormalizerStats::parent_mismatch`; also brokered launches such as `runas`/COM). Mitigated: the creator is carried in the event contract (`ProcessStart::creator`) and matched by `parent.*` conditions (T-72). |
| T-83 | **Lost events**: ETW buffers overrun under load, real-time buffers dropped, consumer queue full, records that cannot be decoded, callback panics. | F | Every source is counted and turned into a session-wide `Lost` event (count + reason): session `EventsLost`/`RealTimeBuffersLost` (polled every second), `RTLostEvent` notifications, the bounded consumer queue (65,536 records), TDH failures, `catch_unwind` in the callback, reorder-buffer overflow (real-time buffer losses report the buffer count as a lower bound). Normalizer incompleteness — late/out-of-order records (release watermark), events whose pid owner is not known yet (never attributed to a stale owner), evicted state, unknown file objects, unresolved renames/registry keys, late start parts, starts without command line — is reported as rate-limited `Lost` events with a reason and counted in `lost_any`; `behave` exits 3. Keywords limit volume (no read, close or query events). Residual: losses still blind rules for the affected period. |
| T-84 | **Decoder attack**: crafted strings in events (command lines, paths, registry data, DNS names) or malformed property buffers. | W | Properties are located by name from the event's TDH schema (one `TdhGetEventInformation` per event type, bounded cache of 64 schemas; the payload walker `locate_properties` is bounds-checked and fuzzed; the first 4 events of each schema are cross-checked against per-property TDH and a schema that disagrees falls back to TDH), every buffer is size-checked (70 KiB cap) and decoded by bounds-checked functions (`etw_decode`, `deny(clippy::indexing_slicing)`, fuzz target `etw_decode` together with the normalizer); command lines are cut to 8,192 characters (`command_line_truncated`), other strings to 4,096, registry previews to 256 printable characters; the human output escapes control/bidi characters. |
| T-85 | **Sensor blind spots**: no ETW-TI (memory writes, APC/thread injection — D-14), kernel-mode actors, renamed LOLBins (image names only; original file name not yet read), cached (fast-I/O) writes that `Kernel-File` does not report, renames whose target name is not in the event and never written through (`renames_unresolved`), renames of files opened before the sensor started (reported with an empty `from`, so `extension_changed` cannot match: `renames_from_unknown`), registry keys with a trailing `\` (now trimmed before matching), UDP traffic (only TCP connects), activity before the sensor starts (snapshot gives processes without command lines), short `EPROCESS` image names when the `Kernel-Process` half of a start is lost. | B | Documented residuals; counters in `NormalizerStats` make the partial cases visible. Phase 6 (memory scanning) and Phase 10 (minifilter) close the biggest gaps. |

## 3.10 Phase 5 findings (AMSI provider, 2026-11-29)

Module `av-amsi` (in-process COM provider, `script` matcher, findings log, registration) and the
rule pack `rules/amsi/` (S-0001…S-0007). Four questions: **E**vasion · **W**eaponization ·
**F**ailure · **B**lind spot.

| # | Scenario | Q | Status / mitigation |
|---|---|---|---|
| T-86 | **In-process AMSI bypass**: patching `AmsiScanBuffer`/`AmsiOpenSession` in `amsi.dll`, setting `AmsiUtils.amsiInitFailed` or clearing `amsiContext`, unhooking, or loading a private copy of `System.Management.Automation`. Every provider in that process goes blind, ours included. | E | Partial: the bypass code itself usually reaches AMSI first and is detected (S-0002 reflection, S-0003 patching, S-0006 Defender tampering) — but in passive mode it is only recorded, and once a patch succeeds nothing more arrives. Residual: integrity checks of `amsi.dll` from outside the process and kernel/ETW sources (Phase 6 memory scanning, Phase 10). Obfuscated bypass strings (`'Amsi'+'Utils'`, `-f` format strings, `[char]` casts) are resolved by the deobfuscated match view, and a bypass split across commands of one session is completed by the session memory (D-52). |
| T-87 | **PowerShell v2 downgrade** (`powershell -Version 2` has no AMSI) or hosts that never call AMSI (custom runspaces on old .NET, `System.Management.Automation` loaded by an unmanaged host without AMSI). | E, B | S-0007 flags the downgrade request when the calling script is itself scanned; ETW behaviour rules see the command line (`-version 2`). The v2 engine is removed from current Windows builds. Hosts without AMSI are a blind spot. **Open item (D-52): 32-bit (WOW64) hosts** load AMSI providers from the 32-bit registry view and need an x86 DLL; only the x64 DLL is built and registered, so 32-bit PowerShell (`SysWOW64\WindowsPowerShell`), 32-bit Office/VBA and other x86 hosts are a blind spot until an x86 build is added (Phase 9 installer). |
| T-88 | **Provider crashes or stalls the host**: hostile content (huge scripts, invalid UTF-16, huge Unicode lowercase expansions, many overlapping literal hits, quote/format/char-cast storms for the deobfuscator) or a malformed `IAmsiStream` from a buggy host (short, zero, oversized or endless reads). | W, F | The whole content is scanned as a stream (D-52): decoded and normalised into 256 KiB windows with a 4 KiB overlap, so transient memory is bounded per decoding (≈ 1 MiB) whatever the content size; at most 64 MiB and 2 s per request, anything beyond is reported `partial`/`unscanned`; one linear Aho-Corasick pass per view; the deobfuscator is one linear pass with bounded look-ahead (4 KiB literals, 32 format arguments, 1024 char codes) and a capped output; at most 16 hits, excerpts ≤ 256 characters; a content address is never turned into a slice longer than the budget; every attribute read with an explicit size, every HRESULT checked, returned sizes larger than the request rejected; the session memory is capped (64 sessions × 32 rules, 10-minute expiry) behind a poison-tolerant mutex; reference counting is null-safe and saturating; every export and COM method is wrapped in `catch_unwind` (silent panic hook, local to the DLL's std); `DllCanUnloadNow` returns `S_FALSE`; no YARA-X/wasmtime in-process. Fuzz target `amsi_script` (incl. streaming equivalence and session bounds); Windows mock-stream unit tests. |
| T-89 | **Findings log privacy, integrity and availability**: scripts can contain credentials and tokens; any user process writes findings; a non-administrator can try to blind the log (fill it to its cap, hold an exclusive handle so opens fail with a sharing violation, plant links). | W, F, B | Records carry rule ids, SHA-256, app/content names (≤ 260 characters, sanitised), sizes and ≤ 256-character excerpts of normalised text only — never the content. `register` creates the directory (SYSTEM/Administrators only; a pre-existing directory not owned by them is refused; no reparse point anywhere on the path) and the file owned by Administrators (an existing one must be admin-owned, a plain file with exactly one link); Authenticated Users may only append. The provider never creates the log (`OPEN_EXISTING`) and refuses a reparse point or a file with more than one link. **Blinding (D-52):** a record that cannot be written is counted per process, reported in the next successful record (`dropped`) and, rate-limited to one event per minute, written without content (count, rules, app, SHA-256) to the Windows Application event log under the source `AvProject-AMSI`, which users cannot clear or alter. **Residual:** any user can still fill the log to its 64 MiB cap or lock it, after which findings survive only as the counter and the rate-limited events (rotation by the low-privilege writer is not possible safely; the Phase 9 service channel will own the log); users can also write forged events under our source name and forge log lines (not authenticated until Phase 9); the Application log itself can be flooded so that old events rotate out; AppContainer hosts may be unable to write either sink; an excerpt can still contain part of a secret next to a match. |
| T-90 | **Registration as an attack vector**: the DLL path is loaded into every AMSI host (including elevated and SYSTEM processes, and COM loads it with `LOAD_WITH_ALTERED_SEARCH_PATH`, so its directory is searched for its dependencies), so a user-writable DLL location is a privilege escalation; configuration from the host environment would let the scanned script redirect or disable logging. | W | Registration is an explicit administrator command (`av-cli amsi register`, never implicit); relative paths are refused; **since D-52 `register` (and `DllRegisterServer`) refuses a DLL unless the file and every ancestor directory are owned by SYSTEM/Administrators/TrustedInstaller, are not reparse points and grant no non-administrator principal write/append/delete/permission/owner rights** (DLL directory: also no add-file/add-subdirectory/delete-child; higher ancestors: no right that could rename or replace an existing component — creating new folders in `C:\` is allowed). `--allow-unsafe-dll-path` overrides this with a loud warning, for CI runners only (the acceptance test also checks that a copy in the user's temp directory is refused). Configuration is read only from HKLM; the default log path comes from `SHGetKnownFolderPath`, never from environment variables. Residual: the check is a point-in-time check at registration (an administrator can later loosen ACLs); the provider DLL is not yet Authenticode-signed: on systems with `HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits` = 0x2 it will not load (the CI acceptance test relaxes this on the runner only and restores it); signing is Phase 9. |
| T-91 | **Content that never reaches AMSI deobfuscated**: obfuscation resolved by native code, data passed to `Add-Type`/reflection as bytes, .NET assemblies loaded from byte arrays (AMSI passes raw bytes; our literal rules target script text), Office VBA AMSI call logs. | B | Literal rules cover the script layer only; the test marker proves that PowerShell hands over the deobfuscated script block (CI acceptance). Since D-52 content from unrecognised hosts is matched in both decodings (UTF-16LE and UTF-8), and common string obfuscation (concatenation, `-f` format strings, `[char]` casts, `-join`) is resolved in a second match view; expressions built from variables or longer than its bounds, or straddling a window boundary by more than 4 KiB, are not. **Open item: 32-bit hosts** (see T-87) never reach our x64 provider. Residual: binary .NET content is decoded as lossy UTF-8 (strings in the `#US` heap are UTF-16 and missed); ML/YARA on AMSI content would need the out-of-process service (Phase 9). |

## 3.11 Phase 6 findings (memory scanner, 2026-11-29)

Module `av-memscan` (region enumeration, chunked reads, YARA per region, memory heuristics,
image-vs-disk code check; Windows backend and Linux development backend), `av-cli memscan` and the
simulator `av-sim mem-decrypt` (D-51, `docs/PHASE6_PLAN.md`). Four questions: **E**vasion ·
**W**eaponization · **F**ailure · **B**lind spot.

| # | Scenario | Q | Status / mitigation |
|---|---|---|---|
| T-92 | **Payloads that are not decrypted while we look**: sleep obfuscation (Ekko/Foliage-style re-encryption of the implant between callbacks), encrypted-at-rest stages, payloads freed or re-protected right before or during the scan (scanning race), `PAGE_GUARD`/`PAGE_NOACCESS` toggling so regions look unscannable. | E | On-demand scans only see what is resident and readable at that moment; guard and no-access regions are counted as unscannable (never read, because touching a guard page changes the target's behaviour). Kernel guard pages inside readable mappings (Linux `MADV_GUARD_INSTALL`) are recognised only through the kernel's own pagemap flag and counted in `guard_bytes` (D-54); they hold no data, so they cannot hide a payload, and any unreadable page without that flag stays a `partial` gap. Heuristics still flag the executable private/RWX regions that sleeping implants keep (`MEM-PRIVATE-EXEC`, `MEM-RWX`, capped at 35). Residual: needs triggered scans at the right moment (behaviour alerts/AMSI hits, Phase 9) and thread-stack/timer-queue analysis (later). |
| T-93 | **Module stomping and code patching**: shellcode written over a legitimately loaded DLL's `.text` (image-backed, so `MEM-PRIVATE-EXEC` does not fire), inline hooks, process hollowing with a replaced main image. | E | Main image only (D-53): every executable section is compared with the file over its virtual size; relocated bytes are recomputed with the load delta and compared, so patched pointer slots are found; only the import address table and non-HIGHLOW/DIR64 relocation types are masked (`MEM-CODE-MODIFIED`). A file that declares relocations over more than a quarter of its code raises `MEM-RELOC-DENSITY`. A capped (32 MiB) or interrupted comparison is `incomplete` (status `partial`), never "unmodified". YARA still scans every image region. Residual: stomped DLLs other than the main image are not detected yet; legitimate hot-patching or security products' hooks in the main image cause a low-score signal only. |
| T-94 | **Rule strings across chunk borders and budget exhaustion**: matches split by a chunk border, regions above the per-region cap, processes larger than the byte/time budget, huge region counts. | E, F | Chunks overlap by 4 KiB, so any string up to 4 KiB crossing a border lies inside one chunk (exhaustive planner test); longer YARA strings are a documented limit. Every cap (50,000 regions, 64 MiB per region, 1 GiB / 60 s per process, 5 s per chunk, 65,536 processes for `--all`) and every early end of the region enumeration (query error, no progress, query cap) yields a `partial` status or exit code 3 with a reason, never a silent clean (D-53). An unreadable page no longer hides the rest of its chunk (page-by-page retry). |
| T-97 | **Rule strings split across two adjacent regions**: a payload laid out so that a string crosses a region border (an RW region followed by an RX region after `VirtualProtect` on part of an allocation, or two adjacent allocations), so neither region holds the whole string. | E | The last overlap bytes of a region are carried into a seam scan with the first bytes of the next region when the two are adjacent and both were read to the border (D-53; unit test with a string split at a region boundary); hits are attributed to the second region with the seam range as their path. Not joined across gaps, unscannable regions or partially read borders (cannot be read contiguously anyway). Residual: strings longer than the overlap; a rule already found in the previous region's last chunk is not reported again for the seam. |
| T-98 | **Main-image header tampering to escape the image check**: a hollowed process wipes or forges its in-memory MZ/PE headers, sets `IMAGE_FILE_DLL`, makes the header page no-access, or rewrites `PEB.ImageBaseAddress`, so the scanner cannot find or compare the main image. | E | The main image is located from the PEB and confirmed by the kernel's mapped-file record (`GetMappedFileNameW` vs the native image path), never from the in-memory headers (D-53). A PEB base that is not a mapping of the image file, no mapping of the image file at all, or no parseable non-DLL image at the base raises `MEM-IMAGE-MISMATCH`; when the base cannot be determined the check is `failed` and the process `partial` (exit code 3), never clean and complete. Residual: an attacker who remaps a modified copy of the same file as an image section at the PEB base passes the location check and is left to the code comparison; the heuristic score is capped below `Suspicious`. |
| T-95 | **The scanner as a secret dumper**: a tool that reads every process's memory could leak passwords, tokens and keys through its reports or be abused to read another user's process. | W | Reports hold addresses, sizes, protections, rule ids and rule descriptions only — never bytes (unit and acceptance tests assert the payload does not appear in the JSON). The handle has `PROCESS_QUERY_LIMITED_INFORMATION \| PROCESS_VM_READ` only (no write, no thread or VM-operation rights), read buffers are preallocated or wiped before any reallocation and zeroed after use (D-53), and the Linux development backend refuses everything but its own process and direct children. The OS access check decides which processes can be read (no privilege is enabled by the scanner). |
| T-96 | **Protected processes, kernel memory, other security products**: PPL processes (LSASS with RunAsPPL, Defender) cannot be read from user mode; kernel memory is out of reach; other anti-malware processes hold signature bytes and may produce YARA false positives. | B, F | Protected processes are detected with `GetProcessInformation(ProcessProtectionLevelInfo)` and reported as *skipped* (exit code 3), access-denied and exited processes likewise; this scanner's own process is skipped because it holds the compiled rules. Residual: kernel-mode and PPL coverage need a driver (Phase 10); false positives on other security products need an allow list keyed on signer (later). |

## 3.12 Phase 1.5 WP A findings (overlay carving and padding removal, 2026-11-29)

Modules `av-scan::carve` (embedded-object candidates, trailing-run measurement in memory and
backwards from a file), `av-scan::pe` (`analyze_pe_layout`, `image_extent`,
`recognise_installer`, `mapped_image_end`) and the engine's carving / `<trimmed>` logic and
`Engine::scan_file` (D-55, D-56, D-57, refined after the independent audit by D-58;
`docs/PHASE1_5_PLAN.md` WP A). Four questions: **E**vasion ·
**W**eaponization · **F**ailure · **B**lind spot.

| # | Scenario | Q | Status / mitigation |
|---|---|---|---|
| T-99 | **Padding that is not one repeated byte**: pseudo-random or multi-byte-pattern padding (`ABAB…`, a repeated block), padding followed by a few non-padding bytes, padding in the middle of the file, or padding inside an inflated last section followed by a short trailer, so the trailing-run check finds no long run and the file stays above `max_file_size`. | E, B | Only a trailing run of one byte value longer than 8 MiB **outside the mapped image** is removed (D-57, D-58): the run is counted only from the end of the headers and every section's mapped raw data (`pe::mapped_image_end`, `SizeOfRawData` capped by the aligned `VirtualSize` and by `SizeOfImage`), so a legitimate section of zeros is never trimmed (audit finding M-2), while zeros in raw data inflated beyond the mapped size still are. A prefix of a larger object is never trimmed (M-1). Everything else keeps the pre-existing behaviour: the first `max_file_size` bytes are scanned and the file is `Partial` with "file larger than max_file_size" (CLI exit 3 if nothing else is found), never a silent clean; the report marks the prefix hash (`hashed_bytes`) and the hash DB is not consulted for it. Residual: periodic-pattern detection, fuzzy hashes over the head (TLSH, WP E) and emulation (Phase 6.5) are later layers; a payload placed after more than `max_file_size` bytes of random data is not scanned. |
| T-100 | **Payload split across overlay pieces or hidden in installer formats**: a payload split into chunks around the certificate table, spread over several embedded objects, compressed in a format we do not unpack (NSIS, Inno Setup, cab), encrypted, or placed beyond the 128 MiB search window of a large overlay. | E, B | Each region (overlay before and after the certificate table, section slack, unverified certificate bytes) is its own child object scanned by hash, YARA (whole region), file type and archive walk; embedded PEs/archives inside the first 128 MiB of each region are further children (D-55, D-58). A region longer than the window is `Partial` with the reason. Residual: strings crossing region borders are not joined (each region is a separate object); NSIS/Inno/cab payloads are only hashed and YARA-scanned as raw bytes; encrypted overlays decrypted by the stub at run time need emulation (Phase 6.5) or the memory scanner. |
| T-101 | **SFX/installer lookalike stubs**: a dropper copies the 7-Zip SFX configuration block, a RAR/7z signature, the Inno Setup data identifier or the NSIS `firstheader` into its overlay so that the scanner treats the payload as a trusted installer. | E | Recognition (D-56) changes exactly one thing: the overlay-shape heuristic `PE-OVERLAY-HIGH-ENTROPY` (score 10, under the PE cap of 35) is dropped and `PE-INSTALLER` (Info) is added. Carving does not consult the recognition at all, so the payload is carved and scanned exactly as for any other PE (tests: EICAR inside a 7-Zip SFX, WinRAR SFX and NSIS-marked overlay stays Malicious). No signal is ever lowered by a benign source and no stage is skipped, so the lookalike gains at most 10 heuristic points on an uncorroborated PE (audit L-6: by design). Residual: until signer lists exist (WP C) recognition is marker-only. |
| T-102 | **Carving bombs**: overlays packed with fake magics, chains of nested PEs each with its own overlay, embedded PEs whose headers claim to span the rest of the overlay, multi-entry archives whose every member header looks like a new archive, archives inside overlays inside archives, gigantic overlays — to exhaust time/memory or to push the real payload past a cap. | W, F, E | Candidates need validated headers (PE: `e_lfanew` ≤ 64 KiB + `PE\0\0`; zip: version, reserved flags, method, name length; tar: header checksum; gzip: flags/XFL/OS; cab: version; 7z: start-header CRC; RAR 4/5: CRC of the first header, D-58/L-1), so random data and bare signatures do not yield one. Each object is carved to its own end (`carve::RegionCarver`, D-58/H-3): a zip from the first local header its central directory lists to the end of its EOCD record, a tar to its end-of-archive blocks, a gzip chain to the end of its last member (decoded with output discarded, ≤ `max_entry_size` per member, deadline checked), a 7z by its start header, a RAR to its end-of-archive block, a cab by `cbCabinet`, a PE to the end of its image; a length that cannot be determined runs to the region end. A candidate inside bytes the carved object's own scan delivers (zip entries, tar headers and read members, an embedded PE's image) is not carved again, and inside a 7z/RAR/gzip/cab no candidate of the same kind is — so a 100-entry zip or a 400-member tar is one child (not one per member header), and unterminated RAR decoys collapse into one child. Carved objects are sub-slices of bytes already in memory; per top-level file at most 64 carved objects and 1 GiB of carved bytes, a 128 MiB search window per region, every child counts against the depth budget (overflow → `LIMIT-DEPTH`) and the deadline; a cap that stops carving makes the object `Partial` with the offset and the reason (D-55). Header sizes never move the search position, which advances one byte past every candidate. Fuzz targets `overlay_carve` and `engine_carve`. Residual: an attacker who places 64 *valid, terminated* decoy archives before the payload exhausts the object cap — the file is then `Partial` (exit 3), and the payload bytes are still inside the region object's YARA scan; data hidden inside a zip entry's claimed compressed range after the end of its deflate stream, or in unreferenced space inside a 7z/RAR/gzip/cab span, is YARA-scanned as raw region bytes but not carved for candidates of the same kind. |
| T-103 | **Padding as a resource attack on the scanner**: multi-gigabyte padded files to stall the reader, or a file changed between the backwards padding check and the forward read (TOCTOU) so the reported hash or the trimmed content does not match what was verified. | F, E | The backwards reader verifies at most 4 GiB of run (`max_padding_scan`) in chunks of 64 bytes doubling to 1 MiB and checks the deadline per chunk; a longer run or the deadline leaves the file untrimmed and `Partial` ("trailing padding of at least N bytes was not removed"). The forward pass hashes every byte, keeps at most `max_file_size` bytes of content and re-verifies every padding byte; a mismatch or a length change makes the report `Partial` ("the file changed while it was scanned"). A deadline hit or an I/O error in either pass is a `Partial` reason, not an error of the scan (D-58/L-3); whenever the forward pass did not hash exactly the whole unchanged file, the report sets `hashed_bytes`, the hash DB is not consulted and `av-cli quarantine add` refuses the file (L-2, M-3). Both passes read through the one handle the scan was opened with; the file is never re-opened by path. A handle that cannot seek (pipe) is read forward without the padding check (P-3). |
| T-104 | **False positives from carving**: legitimate installers with large compressed overlays, .NET single-file bundles with hundreds of embedded assemblies, random compressed data that happens to contain a magic, signed files with appended data, linkers that leave section slack. | F | High-entropy installer payloads lose the overlay heuristic (D-56). A false archive candidate is carved as a child and walked: besides `ARCHIVE-MALFORMED` (10) and `Partial` it can produce *every* archive-walk signal — `LIMIT-ENTRIES`/`LIMIT-TOTAL-BYTES` when a member header of a large archive was carved as a new archive, `ARCHIVE-ENCRYPTED` (40), `ARCHIVE-PATH-TRAVERSAL` — and detections on its members; this is why (D-58/H-3) member headers of an archive that is already carved are no longer candidates, and candidates need CRC-valid headers where the format has one. A bundle with more than 64 embedded objects is `Partial` (exit 3), not a verdict; `PE-BLOAT` (10) stays below the threshold under the PE cap and is never raised for padding inside the mapped image (M-2); `PE-SECTION-SLACK` is Info only. A well-formed certificate table (validated `WIN_CERTIFICATE` chain with DER blobs) is never carved; zero bytes after a DER blob are padding. Acceptance gate: the System32 calibration (D-22/D-45) must stay at 0 Malicious / 0 Suspicious on the Windows CI runner. Residual: a carved, independently suspicious embedded object (e.g. an encrypted archive, D-44) makes its parent Suspicious through the worst-child rule — intended, but new for installers that embed password-protected archives; an embedded PE carries its own PE heuristics and signature signals, so a bundled third-party binary with weak heuristics plus a broken signature could reach Suspicious on its own (audit P-2; a bundle of clean PEs stays Clean, test `installer_bundling_clean_pes_is_clean`). |
| T-105 | **Payload inside declared section raw data** (audit finding H-1): the last section's `SizeOfRawData` is raised over an appended archive, so the payload lies "inside the image" and was never carved (Clean, Complete). | E | Raw data beyond what the loader maps (`SizeOfRawData` larger than `VirtualSize` rounded up to `FileAlignment`, or than the room left in `SizeOfImage`; a `VirtualSize` of 0 maps the raw size) is section slack (`pe::PeLayout::slack`), carved as `<slack:0x…>` like an overlay region and searched for embedded objects; `PE-SECTION-SLACK` (Info) records its size, so large slack is never silent (D-58). Test `payload_inside_inflated_section_raw_data_is_carved_as_slack`; a normally linked image has no slack. Residual: payloads inside *mapped* section data (resources, a `VirtualSize` that covers the payload) are part of the image: they are YARA-scanned with the image but not carved, as for any resource. |
| T-106 | **Payload inside the security-directory range** (audit finding H-2): the certificate table was cut out of the overlay by its directory entry alone, so a payload inside a fake certificate body, or a security directory pointed at the whole overlay, was never scanned (status Complete). | E | Only bytes that parse as a `WIN_CERTIFICATE` chain (`dwLength` ≥ 8 inside the table, 8-byte aligned entries, revision 1.0/2.0, `WIN_CERT_TYPE_PKCS_SIGNED_DATA` holding a definite-length DER `SEQUENCE`) are excluded. Non-zero bytes after the DER blob inside an entry (CVE-2013-3900 style) and a malformed table as a whole are carved as `<cert:0x…>` and searched for embedded objects; a malformed table also makes the object `Partial` with the reason (D-58). Tests `payload_inside_a_non_der_certificate_body_is_carved_and_partial`, `security_directory_over_the_whole_overlay_is_carved_and_partial`, `data_after_the_der_blob_inside_a_certificate_entry_is_carved`. Residual: data *inside* a syntactically valid DER blob (e.g. an unauthenticated attribute) is left to the signature check (`av-sig`) and is not carved. |

**Blind spots kept on purpose:** non-PE files are never trimmed (padded scripts, documents and
archives above the size cap are scanned as a prefix, `Partial`); a padded object's own bytes are
not YARA-scanned — only its `<trimmed>` content is, so YARA rules that rely on `filesize` or on a
pattern that runs into the padding see the trimmed object; the engine does not unpack cab,
NSIS or Inno Setup data.

## 3.13 Phase 1.5 WP B findings (identical objects scanned once, match byte ranges, 2026-11-29)

Modules: the engine's per-scan cache of identical objects (`av-scan::engine`, H-10, D-59) and
the evidence model (`av_core::Evidence` on `Signal`, filled by `av-scan::yara`, `av-scan::pe`
and the engine; rebased by `av-memscan`; H-11, D-60; `docs/PHASE1_5_PLAN.md` WP B). Four
questions: **E**vasion · **W**eaponization · **F**ailure · **B**lind spot.

| # | Scenario | Q | Status / mitigation |
|---|---|---|---|
| T-107 | **Cache poisoning of the duplicate cache**: an attacker places a copy of a payload container where it can only be scanned partly (at the depth limit, after the deadline, after the carving caps are used up, or under a YARA timeout) *before* a copy that could be scanned completely, hoping the second copy inherits a partial, clean result; or relies on a name that is only checked on the first copy; or crafts two different objects with the same key. | E, W | The cache key is the content's SHA-256 (collisions are not a practical concern) plus whether the object's container walk was enabled, so only byte-identical objects scanned the same way share a result. A duplicate always inherits the first object's **status** — a partial first object makes every copy `Partial` (exit code 3), and a first object whose descendants were not completely scanned gives each copy a `Partial` reason ("identical to …, whose contents were not completely scanned"), so a copy never looks more complete than the scan that produced its result. A partial result is reused only at the same or a greater depth: a copy higher up in the tree, where the depth budget may let the walk reach the payload, is scanned again (`stats.dedup_rescans`, test `partial_result_from_deeper_does_not_hide_a_shallower_copy`); every other budget (deadline, total bytes, entries, carving objects/bytes) only shrinks during a scan, so a rescan elsewhere could not get further. Identity signals (hash DB, extension mismatch, name tricks such as RTLO or double extensions) are evaluated for every copy under its own name and never copied (test `duplicate_under_another_name_gets_its_own_name_signals`); the top-level object is never taken from the cache. Fuzz target `engine_carve` checks that a duplicate names an earlier object with the same SHA-256 and is incomplete whenever that object's subtree is. |
| T-108 | **Cache as a resource attack**: thousands of distinct members to grow the cache, or results with huge signal lists, to exhaust memory. | W, F | The cache holds results (signals, status, the first object's path), never object bytes, and is bounded per top-level scan (`DedupLimits`: 4,096 entries, 8 MiB estimated). When a result does not fit it is not stored, the object is scanned normally and counted in `stats.dedup_uncached` — nothing is skipped (test `full_dedup_cache_scans_normally_and_counts`). Rescans of one key are bounded by the depth budget (each happens strictly higher in the tree). Archive extraction itself is unchanged and still charged to the shared budget, so duplicates cost extraction but no YARA/PE/carving work. |
| T-109 | **Evidence leaking content or bloating reports**: match ranges could reveal what was matched, or a file with millions of matches could inflate every report. | W, F | Evidence entries carry only `offset`, `length`, the rule's `pattern_id` or a fixed label (`overlay`, `slack`, `padding`, `section <name>`; labels and pattern ids cut to 64 bytes) — never the matched bytes (test asserts the EICAR bytes are absent from the serialized signal; memory reports keep offsets relative to the address range, no bytes). At most 16 entries per signal and 64 per object; dropped entries are counted in `evidence_truncated` (tests `evidence_caps_count_truncation`, `evidence_cap_counts_truncated_matches`). The YARA extraction reads match counts from yara-x's exact-size iterators and walks at most the cap per rule (yara-x keeps ≤ 1,000 matches per pattern), so there is no quadratic work. De-duplication by `(source, id)` in the memory scanner merges evidence (bounded, identical entries once); entries it cannot express (a seam match starting in the previous region, another range) are counted, never silently dropped. `decide` ignores evidence (test `evidence_does_not_change_the_decision`). |
| T-110 | **Misleading offsets**: an analyst or a later remediation step reads an evidence offset as an absolute file position although it belongs to a decompressed archive member or a carved child. | F | Offsets are always relative to the object that carries the signal (documented on `Evidence::offset`). `ObjectReport::file_offset` gives the object's own start inside the top-level file when it has one (top-level 0, carved and `<trimmed>` objects through the `carved.offset` chain); it is absent for archive members and everything below them, whose bytes have no file position. Absolute position = `file_offset + offset` (test `eicar_in_overlay_evidence_is_relative_to_the_child`). |

**Blind spots kept on purpose:** a duplicate lists no children of its own (they are listed once,
under the first object; `duplicate_of` names it, and because names can repeat inside an archive
the SHA-256 identifies it); identical content is recognised only within one top-level scan, not
across files (the real-time verdict cache, Phase 3, covers repeated files); evidence beyond the
caps is only counted.

## 4. Cross-cutting design decisions (derived from this model)

1. **Liveness ≠ health.** T-01, T-02, T-04, T-05, T-06 and T-13 leave the agent "running". An independent component generates and verifies a **canary event** that must pass through the sensor → engine → log → UI pipeline within N seconds.
2. **Rollback protection and atomic upgrade** (T-03, T-07, T-34): signed monotonic counters for the engine, rules, model and configuration.
3. **Remediation is the most dangerous code path** (T-12, T-13, T-16, Aikido): handle-based, reversible, low-privileged where possible; data containers are never deleted automatically.
4. **Parsers stay out of the privileged process** (T-15, T-37).
5. **A2 = game over** is the honest baseline (T-04, T-07, T-08, T-09–T-11); the goal is tamper **evidence**.
6. **File-centric scanning** misses fileless social engineering (T-18, T-23), script execution inside a trusted host process (T-19, T-20, T-32, T-33) and guest operating systems (T-29–T-31) → process lineage and behavior rules are required; otherwise COVERAGE explicitly says "absent".
7. **Provenance tracking independent of MotW** (T-21, T-22): a "who wrote it, where did it come from" record for every file.

---

## 5. Sources (selected)

- EDR-Freeze: https://www.bleepingcomputer.com/news/security/new-edr-freeze-tool-uses-windows-wer-to-suspend-security-software/
- EDRSilencer: https://www.trendmicro.com/en_gb/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html
- BYOI: https://www.sentinelone.com/blog/protection-against-local-upgrade-technique-described-in-aon-research/
- Blocking EDR with WDAC: https://labs.beazley.security/articles/disabling-edr-with-wdac
- Bind Link: https://www.bitdefender.com/en-us/blog/businessinsights/bind-link-abuses-windows-feature-edr-evasion-technique
- defendnot: https://www.huntress.com/blog/defendnot-detecting-malicious-security-product-bypass-techniques
- Windows Downdate: https://thehackernews.com/2024/08/windows-downgrade-attack-risks-exposing.html
- False File Immutability: https://www.elastic.co/security-labs/false-file-immutability
- Bring Your Own EDR: https://www.akamai.com/blog/security-research/2026/aug/bring-your-own-edr-turn-commercial-edr-trojan-horse
- TDSSKiller abuse: https://www.threatdown.com/blog/new-ransomhub-attack-uses-tdskiller-and-lazagne-disables-edr/
- truesight.sys: https://research.checkpoint.com/2025/large-scale-exploitation-of-legacy-driver/
- HookSignTool: https://blog.talosintelligence.com/old-certificate-new-signature/
- EDR = Erase Data Remotely: https://www.safebreach.com/blog/edr-erase-data-remotely-by-cooking-unforgettable-byte-signature-dish/
- Defender 2026 zero-days: https://helpnetsecurity.com/2026/04/17/microsoft-defender-zero-days-exploited/
- ESET CVE-2024-11859: https://thehackernews.com/2025/04/new-tcesb-malware-found-in-active.html
- ClamAV CVE-2025-20260: https://nvd.nist.gov/vuln/detail/CVE-2025-20260
- MagicDot: https://www.safebreach.com/blog/magicdot-a-hackers-magic-show-of-disappearing-dots-and-spaces/
- ClickFix: https://www.theregister.com/2025/08/22/clickfix_report/
- GrimResource: https://www.elastic.co/security-labs/grimresource
- AppDomainManager: https://jp.security.ntt/tech_blog/appdomainmanager-injection-en
- LNK stomping: https://www.elastic.co/security-labs/dismantling-smart-app-control
- 7-Zip CVE-2025-0411: https://nvd.nist.gov/vuln/detail/CVE-2025-0411
- Quick Assist: https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/
- Early Cascade: https://www.outflank.nl/blog/2024/10/15/introducing-early-cascade-injection-from-windows-process-creation-to-stealthy-injection/
- Waiting Thread Hijacking: https://research.checkpoint.com/2025/waiting-thread-hijacking/
- Curly COMrades: https://www.bitdefender.com/en-us/blog/businessinsights/curly-comrades-evasion-persistence-hidden-hyper-v-virtual-machines
- CRON#TRAP: https://www.securonix.com/blog/crontrap-emulated-linux-environments-as-the-latest-tactic-in-malware-staging/
- Akira webcam: https://www.s-rminform.com/latest-thinking/camera-off-akira-deploys-ransomware-via-webcam
- Shai-Hulud 2.0: https://securelist.com/shai-hulud-2-0/118214/
- Copilot CVE-2025-53773: https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection
- MVI criteria: https://learn.microsoft.com/en-us/defender-xdr/virus-initiative-criteria
- ELAM prerequisites: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam-prerequisites

## 6. Addendum (HydraDragon) — threats introduced by the proposed additions

> Source: review of the HydraDragonAntivirus project (2026-11-28). **Proposal — awaiting approval;** nothing below changes accepted decisions or the phase order. Details: `docs/PLAN_ADDENDUM_HYDRADRAGON.md`. IDs use a provisional `T-HD-n` prefix so they cannot collide with Phase 3 entries; they get
normal T-numbers when approved.

| ID | Threat | Category | Mitigation (proposed) |
|---|---|---|---|
| T-HD-1 | **Allow-list early exit abused** (stolen trusted cert or poisoned clean-hash list skips expensive layers) | E, W | Early exit never skips hash/YARA, only when harmful score = 0; signer lists revocable and delivered by signed updates; rescan on rule update |
| T-HD-2 | **File-type gate evasion** (polyglots, damaged MZ, prepended junk) | E | Gate on any matching magic within the first N KiB + overlay probing; YARA/hash always run |
| T-HD-3 | **Rule-file exemption abused** (malware named `*.yar`) | E | Exemption only for content that compiles as our signed rule pack, never by extension |
| T-HD-4 | **Emulator anti-emulation** (timing, CPUID, incomplete PEB, unsupported instructions, budget exhaustion) | E, B | Emulation is a signal source only; budget exhaustion = `Partial`, never clean |
| T-HD-5 | **Emulator compromise** (Unicorn CVE-2021-44078 sandbox escape, CVE-2022-29692 UAF, heap overflows in 2025–2026; libmwemu equally unproven) | W | Runs only in the worker / separate helper: AppContainer, job object (memory/CPU/time, kill-on-close), low integrity, one process per sample; fuzz both sides of the protocol, service-side decoder first; helper hash verified before launch |
| T-HD-6 | **Helper replaced/hijacked** (planted `av-emu-unicorn.exe`, DLL search-order hijack) | W | Installed under the protected program directory; hash/signature check; absolute path launch; safe DLL search mode |
| T-HD-7 | **Probabilistic filter / mmap DB tampering** (file changed while mapped, crafted DB) | W, F | Built and signed by `av-update`; verify before mapping; write-deny sharing; exact check after the filter |
| T-HD-8 | **Script parser DoS** (deep nesting, huge tokens) | W | Pre-parse depth scan with hard cap; stack-bounded thread in the worker; fuzz targets `js_ast`, `ps_tokenize` |
| T-HD-9 | **Behaviour correlation state exhaustion** (event floods evicting partial matches) | E, W | Bounded state per process, overflow counters, never silent (brief §6) |
| T-HD-10 | **"Unknown" alert fatigue** (most user files are unsigned) | F | Unknown is a prioritisation input, never an alarm on its own |
| T-HD-11 | **TLS fingerprint randomisation / domain fronting** (network sub-phase) | E, B | JA3/CIDR are weak signals only; no blocking on IP alone |
| T-HD-12 | **TLS interception as attack surface** (if ever built: root CA key theft, downgraded validation) | W | Not proposed — recommended rejection (H-26) |
