# MITRE ATT&CK Coverage Map (Enterprise — Windows)

> Status key: ✅ present · 🟡 partial · ❌ absent · ⛔ out of scope (with rationale)
> Every row: technique, status, module, rule ID, test ID, related threat scenario (THREAT_MODEL T-xx).
> Updated at the end of Phase 1 (static scanner); Phase 3 update (2026-11-28): real-time `av-cli watch` re-runs the same static detections when files are written (acceptance on Linux; the Windows sensors' unit tests pass on the Windows CI runner), so rows marked P1/P3 now also apply on write. Phase 4 engine update (2026-11-28): the platform-neutral behaviour engine and rule pack `rules/behavior/` (B-0001…B-0006) are implemented and tested with synthetic event streams; the Windows ETW sensor (`av_behavior::win`) and one harmless `av-sim` simulator per rule exist (WP2) and are exercised by a blocking Windows CI acceptance step, which passes; the rows stay 🟡 because the rules see only the artifact patterns they were written for. The "Plan" column shows the target phase (P1 = Phase 1, etc.). Phase 1 detections are static (file content and names), so most are 🟡: they catch the artifact, not the behavior. Phase 1.5 WP A update (2026-11-29): overlay carving and trailing-padding removal add T1027.009 and T1027.001 (D-55–D-57), extended by the audit fixes (section slack, certificate-table bytes, exact object extents, D-58); the Windows CI run passed with the System32 calibration unchanged; both stay 🟡 (static artifacts only). Phase 1.5 WP B audit fixes (D-62): the per-scan cache of identical objects changes no detection, status or archive-bomb indicator (`LIMIT-*`) — duplicates are charged their subtree's budget, checked differentially (with/without cache) by tests and the `engine_carve` fuzz target. Phase 1.5 WP C update (D-64): signer lists extend T1553.002 with an exact-thumbprint block list (decisive only when the signature binds the file) and a PUA list; the shipped lists are empty, so detection changes only when a reviewed entry is added. Reputation (known/unknown) changes no detection. Phase 1.5 WP D update (D-72–D-74, D-84–D-87): hash DB v2 changes only the storage of `HASH-SHA256`; the allow-only early exit skips the fuzzy and icon stages for clean-listed or OS-verified `trusted`-signer PE objects without any harmful signal, so those objects get no `FUZZY-*` / `PE-ICON-MASQUERADE` vote (T-139); every other detection is unchanged. Phase 1.5 WP E update (D-75–D-79): TLSH family matches (`FUZZY-TLSH-NEAR` / `-FAR`) and the icon masquerade check (`PE-ICON-MASQUERADE`, T1036.008) are added; both bundled lists ship empty. The Windows CI run of WP D and WP E is still to do. Phase 1.5 audit fixes (D-88–D-94): a padded PE keeps its signer-list result (padding inside the certificate table no longer evades `SIG-SIGNER-BLOCKLIST` / `-PUA`, T1553.002 + T1027.001), a decoy certificate no longer hides a listed signer on the pure path (it becomes a claim), and the icon check also compares the 48/32 px images of the main group (T1036.008). Phase 6.5 WP C update (D-110, D-111): the engine's emulation stage emulates packed-looking whole PE objects with `Unknown` reputation in the separate worker (Windows only; elsewhere they are `Partial`), scans every dump as an `<emu-dump:0x…>` child and adds `EMU-WX-EXEC` (weak) and `EMU-UNPACKED-CLEAN` (caps the packer indicators); T1027.002 stays 🟡. Phase 6.5 WP D update (D-114..D-116): the capability stage matches the vendored capa-rules (273 of 663 rules at the pinned commit) against the static facts of every whole native PE object and against the emulation API trace; every match is an `Info` signal `CAPA-*` carrying the rule's ATT&CK IDs, so capabilities explain what a sample does (and list techniques such as T1027.002 for `packed with UPX`) but change no verdict and no coverage status in this table; scoring them is a later, calibrated decision. Phase 6.5 WP E update (D-117..D-119): file-infector candidates (entry point in the last section or a host `call`/`jmp rel32` into it, unpacked-looking host, `Unknown` reputation) are emulated from the candidate; `VIRUS-SELF-DECRYPT` (Suspicious, the `Emulation` cap rises to 40) and the scanned decrypted body add T1554 (🟡; Windows CI acceptance still to run). Phase 11 update (D-184..D-189): opt-in sandbox detonation (CAPE over REST) adds `Detonation` signals that carry the ATT&CK ids CAPE attributes to its signatures, and the optional LLM analyst adds one capped vote; both are technique-agnostic corroboration (detonation ≤ 60, LLM ≤ 25, never decisive), run only on explicit request with consent, and change no status in this table. Local Windows Sandbox update (D-420..D-426): `detonate --sandbox windows` runs the file in a disposable Windows Sandbox and maps the behaviour rules that fire on its process tree to `DETONATE-WSB-*` `Detonation` signals with the rules' ATT&CK ids — the same cap and the same "corroboration only" status, no change in this table. Phase 7 WP D update (D-130..D-133): static ML detection is technique-agnostic and therefore not a row of its own: every whole native, non-.NET PE object is scored by the committed EMBER2024 models, and `ML-MALWARE-HIGH` (40, both models, test FPR 0.0025 %, TPR 41.5 %) or `ML-MALWARE-MEDIUM` (15, corroborating only, test FPR 0.1 %) adds one capped, never decisive `Ml` vote to whatever technique the file implements (malware delivered as a PE: T1204.002 user execution, T1027.002 packed shells and their dumps, droppers carved from overlays). No status in this table changes: ML raises the chance that an unknown PE reaches `Suspicious` but convicts nothing on its own (T-173..T-176); the Windows CI run is pending. Phase 10 lane 10a update (D-200..D-209): the minifilter adds no detection of its own; it moves the existing static verdict in front of execution — every EXE and DLL image section (and executable data mapping) is sent to the service before it is mapped, and in `Enforce` mode a `Block` verdict fails the mapping (T1204.002, T1574.001 sideloaded DLLs, executables on removable media for T1091) — and its handle protection strips terminate/suspend/inject rights from user-mode handles to the service (T1562.001 "disable security tools" by process termination; administrators and kernel code are not stopped, T-262). No status in this table changes until the test-signing VM acceptance (`docs/PHASE10_PLAN.md` §6) has passed; the default mode is `Audit` (passive, D-41).

> **Phase 13 update (2026-12-04).** The static rule set grew to about 9,600 vetted third-party YARA rules plus hash and network indicator lists (D-284), so many static rows below now have rule coverage beyond the first-party rules; the System32 calibration stays at zero false positives (D-433). Prevention moved into the execution path: a program the guard convicted is block-listed by content and refused at its next start (D-435, T1204.002); an unknown program running elevated is refused when its scan is suspicious and convicted at its first shadow-copy deletion or boot-configuration change (`GUARD-ELEVATED-UNKNOWN`, D-436, T1490); canaries are on by default and the first canary change convicts an untrusted writer (`GUARD-CANARY-WRITER`, D-439, T1486). The minifilter (WP 5, D-441) now also asks at every process creation, denies a frozen (convicted and suspended) process its file changes and process creations, denies changes to the OpenAV service keys while the service runs (T1562.001, T1543.003 against our own services) and counts changes to Run/RunOnce and Defender policy keys (T1547.001, T1562.001). Statuses stay 🟡: these are tested on the CI runner, not across real-world samples.

> **Where a layer runs (D-233).** A row's status says that the detection exists and is tested, not that the installed service runs it. The service (`av-service`) runs the static engine on file changes (real-time protection) and its own self-protection. The behaviour engine (`B-*` rules), the ransomware guard (`RANSOM-*`, response, rollback), the memory scanner and the driver dispatcher run only as foreground `av-cli` commands (`behave`, `guard`, `memscan`, `driver listen`) until they are wired into the service (THREAT_MODEL T-292).

## Summary

| Tactic | ✅ | 🟡 | ❌ | ⛔ |
|---|---|---|---|---|
| TA0043 Reconnaissance | 0 | 0 | 0 | all (pre-endpoint) |
| TA0042 Resource Development | 0 | 0 | 0 | all (pre-endpoint) |
| TA0001 Initial Access | 0 | 2 | 3 | 0 |
| TA0002 Execution | 0 | 2 | 7 | 0 |
| TA0003 Persistence | 0 | 3 | 9 | 0 |
| TA0004 Privilege Escalation | 0 | 1 | 3 | 0 |
| TA0005 Defense Evasion | 3 | 14 | 11 | 0 |
| TA0006 Credential Access | 0 | 0 | 4 | 0 |
| TA0007 Discovery | 0 | 0 | 1 | 0 |
| TA0008 Lateral Movement | 0 | 0 | 2 | 0 |
| TA0009 Collection | 0 | 0 | 4 | 0 |
| TA0011 Command and Control | 0 | 5 | 1 | 0 |
| TA0010 Exfiltration | 0 | 0 | 2 | 0 |
| TA0040 Impact | 0 | 2 | 3 | 0 |

## Detail

### TA0001 Initial Access

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1566.001 | Phishing: attachment | 🟡 | scan (archive, yara, filetype) | ARCHIVE-*, YARA | `eicar_matrix.rs`, `archive/tests.rs`, `av-cli/tests/rar_worker.rs` | P1/P3 | zip/7z/rar/tar/gz recursively scanned (rar through the separate `av-rar-worker` program; without it RAR is reported as not scanned, D-80); password-protected archives flagged (`ARCHIVE-ENCRYPTED`). Office/OneNote/LNK/CHM/HTA parsing still missing |
| T1566.004 | Phishing: voice (vishing) | ❌ | behavior | — | — | P4 | T-23 Quick Assist |
| T1091 | Replication through removable media | 🟡 | device, behavior | B-0009 | `usbtrick` and `av-cli` `volume` unit tests; `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P3/P8 | B-0009 (Phase 8): a process writing `autorun.inf` at any volume root (removability is not visible in the event, D-135). `watch --devices` (Windows; unit-tested on the Windows CI runner, no real device arrival in CI) lists the root of every arrived volume: `USB-AUTORUN-INF` (autorun.inf) and `USB-HIDDEN-FOLDER-DECOY` (hidden folder + same-name runnable decoy) are Suspicious records counted in the watch summary (exit 1); new volumes are also walked and scanned. Passive: the volume is never changed |
| T1195.002 | Software supply chain | ❌ | behavior | — | — | P4 | T-32 Shai-Hulud |
| T1200 | Hardware additions (BadUSB) | ❌ | device, agent | — | — | P3 | HID keystroke timing |

### TA0002 Execution

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1059.001 | PowerShell | 🟡 | behavior, amsi | B-0004, B-0001, S-0001, S-0004, S-0005 | `rule_pack.rs` (synthetic positive/negative streams); `av-amsi` fixture tests; `amsi_acceptance` (CI, deobfuscated script block) | P4/P5 | ETW sensor + simulator test (`av-sim`); AMSI provider sees script blocks after PowerShell deobfuscates them (passive by default); S-0004 also matches the `iwr`/`irm`/`curl`/`wget` aliases and `&('i'+'ex')` (D-52); x64 hosts only; T-86..T-91 |
| T1059.003 | Windows command shell | ❌ | behavior | — | — | P4 | |
| T1059.005 | Visual Basic | ❌ | amsi, scan | — | — | P5 | |
| T1059.007 | JavaScript | ❌ | amsi, behavior | — | — | P5 | Bun/Deno/Node are outside AMSI (T-32) |
| T1047 | WMI | 🟡 | behavior | B-0011 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P4/P8 | remote `wmic /node: process call create` only |
| T1053.005 | Scheduled task | 🟡 | behavior | B-0011 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P4/P8 | remote `schtasks /create /s` only; local task persistence is a P-6 persistence point: tasks added after the baseline are found and deleted on confirmation (D-148, `remediation_acceptance.rs`) |
| T1569.002 | Service execution | 🟡 | behavior | B-0011 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P8 | remote `sc create` only |
| T1204.002 | User execution: file | 🟡 | behavior, scan | B-0001 | `rule_pack.rs` (synthetic positive/negative streams) | P1/P4 | engine + synthetic tests; Windows sensor + simulator test (`av-sim`, CI acceptance step); T-24 MSIX |
| T1204.004 | User execution: malicious copy and paste | ❌ | behavior | — | — | P4 | T-18 ClickFix |
| T1203 | Exploitation for client execution | ❌ | behavior | — | — | P4 | T-15 (against us) |

### TA0003 Persistence

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1547.001 | Run keys / Startup folder | 🟡 | behavior; ransom (P8 remediation) | B-0003 | `rule_pack.rs` (synthetic positive/negative streams); `remediation_acceptance.rs` | P4/P8 | engine + synthetic tests; Windows sensor + simulator test (`av-sim`, CI acceptance step); Startup folder not detected, but Run values and Startup entries added after the persistence baseline are found and undone item by item (D-148); the minifilter counts every user-mode change to a Run/RunOnce key (`registry_audited`, D-441, driver acceptance) |
| T1547.004 | Winlogon helper DLL | ❌ | behavior | — | — | P4 | |
| T1543.003 | Windows service | 🟡 | behavior | B-0008 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P4/P8 | kernel-driver service with an image in a user-writable path (T-10; D-135: the two values are not bound to one key); P9: changes to *our own* service registration (image path, start type, account, failure actions, DACL) raise `tamper.service_config` (D-176, T-213) |
| T1546.003 | WMI event subscription | ❌ | behavior | — | — | P4 | |
| T1546.010 | AppInit DLLs | ❌ | behavior | — | — | P4 | |
| T1546.012 | IFEO injection | ❌ | behavior | — | — | P4 | |
| T1546.015 | COM hijacking | ❌ | behavior | — | — | P4 | |
| T1197 | BITS jobs | 🟡 | behavior | B-0006 | `rule_pack.rs` (synthetic positive/negative streams) | P4 | engine + synthetic tests; Windows sensor + simulator test (`av-sim`, CI acceptance step); `bitsadmin /transfer` only (no BITS COM/PowerShell) |
| T1176 | Browser extensions | ❌ | behavior, scan | — | — | P4 | |
| T1137 | Office add-ins | ❌ | behavior | — | — | P4 | |
| T1574.014 | AppDomainManager | ❌ | scan, behavior | — | — | P4 | T-20 |
| T1554 | Compromise host software binary (file infector) | 🟡 | scan (pe infector finder, emulation) | VIRUS-SELF-DECRYPT (Suspicious, 40, D-118); detections on the decrypted `<emu-dump:0x…>` body; PE-WX-SECTION / PE-ENTRY-OUTSIDE (static) | `pe/infector.rs` tests; `crates/av-scan/tests/emulation.rs` (testkit infected hosts — entry point in the last section and EPO through a redirected host `call rel32`, PE32 and PE32+ — through the fake worker on every host and the real worker on Windows; negatives: packed file, `.rsrc`/`.reloc` tail, `Known` file); `infector_candidates` fuzz | P6.5 | candidates: entry point in the last section or a host `call`/`jmp rel32` into it, unpacked-looking host, `Unknown` reputation; emulated from the candidate (≤ 4, 5 M instructions / 2 s each, Windows only); a signature in the body convicts, otherwise Suspicious at most (T-157–T-160); other hooks (imports, TLS, indirect calls), cave infections and infected DLLs reached only through exports are not covered |

### TA0004 Privilege Escalation

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1068 | Exploitation (including BYOVD) | 🟡 | behavior | B-0008 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P4/P8 | BYOVD precursor only (driver service from a user path); listed-driver and load-time matches: D-136; T-08, T-10, T-11, T-13 |
| T1548.002 | UAC bypass | ❌ | behavior | — | — | P4 | |
| T1055 | Process injection | 🟡 | memscan (behavior later) | YARA on every readable region (e.g. EICAR_EMBEDDED), MEM-PRIVATE-EXEC, MEM-RWX, MEM-CODE-MODIFIED, MEM-IMAGE-MISMATCH (T1055.012; main image located via PEB + mapped-file record, T-98) | `av-memscan` unit tests; `memscan_acceptance` (Linux dev backend; Windows CI step) | P4/P6 | on-demand scans see only resident, readable memory (T-92); main image code check only (T-93); heuristics capped at 35, only YARA convicts; no ETW-TI (T-25..T-28) |
| T1134 | Access token manipulation | ❌ | behavior | — | — | P4 | T1134.004 (parent-PID spoofing) is not detected as such, but no longer hides an Office parent from B-0001: `parent.*` also matches the real creator (T-72) |

### TA0005 Defense Evasion

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1542.003 | Pre-OS boot: bootkit (MBR write) | 🟡 | behavior | B-0007 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P8 | raw write to a physical disk device; kernel blocking is a Phase 10 proposal (P-3) |
| T1542.003 | Pre-OS boot: bootkit — boot-record baseline | 🟡 | boot (user mode) | — | `av-boot` `tests/boot.rs`, `av-cli` `tests/boot.rs`; `boot_windows.rs` (Windows CI, PhysicalDrive0 read-only) | P8 | WP F: MBR/GPT/VBR baseline with HMAC, diff with stable codes, ESP inventory and scan, image-only restore; no live restore or blocking in user mode (D-154..D-159, T-200) |
| T1562.001 | Disable security tools — protected service | 🟡 | service (PPL) + early-launch driver | — | `elam-acceptance.ps1` (CI job `driver-load`) | P13 | WP 7 (D-446): with `--launch-protected` the service runs as PPL-AntiMalware-Light, `taskkill /f` by an administrator is refused without the minifilter; the boot driver report is information only (T-481) |
| T1542.003 | Pre-OS boot: bootkit — MBR/VBR write prevention | 🟡 | driver (disk filter) | — | `av-driver-logic` `disk` tests; `disk-acceptance.ps1` (CI job `driver-load`) | P13 | WP 6 (D-444): boot-area writes from processes outside the in-box disk tools refused in enforce mode, audited otherwise (T-480) |
| T1542.001 | Pre-OS boot: system firmware | 🟡 | boot (report) | — | `secureboot` unit tests; `boot_windows.rs` | P8 | Secure Boot / setup mode / dbx summary reported; firmware implants themselves are out of reach (T-200) |
| T1562.001 | Disable security tools | 🟡 | amsi (service, watchdog P9) | S-0002, S-0003, S-0006 | `av-amsi` fixture tests | P5/P9 | AMSI bypass strings (`AmsiUtils`/`amsiInitFailed`, `AmsiScanBuffer` patching) and Defender preference tampering seen when they reach AMSI before the bypass succeeds (T-86); self-protection P9 (user mode, detect and report): integrity monitor over our binaries, configuration, key, data directory, definitions, update state, log and SCM registration, unauthorised stops refused with `tamper.stop_attempt` (D-176, D-177, T-221..T-225; tamper tests `crates/av-service/tests/tamper.rs`); a killed, suspended (EDR-Freeze) or deadlocked service is restarted by the progress watchdog with `service.restarted`, a stopped watchdog by the service with `tamper.watchdog` (D-172, T-214; `tests/watchdog.rs`, Windows CI step `tests/windows_scm.rs`); prevention needs Phase 10 (T-01..T-06, T-09); with the minifilter in enforce mode, changes to the OpenAV service keys are denied while the service runs and Defender policy key changes are counted (D-441, T-479; driver acceptance) |
| T1562.004 | Modify firewall (WFP) | ❌ | service | — | — | P9 | T-02 EDRSilencer |
| T1562.006 | Indicator blocking (ETW) | ❌ | behavior | — | — | P4 | EventsLost monitoring |
| T1562.010 | Downgrade attack | 🟡 | amsi (update P9) | S-0007 | `av-amsi` fixture tests | P5/P9 | PowerShell `-Version 2` requested from a script (T-87); our own update downgrade: refused since P9 (strictly increasing release counter in a MAC'd state, replay and expiry refused, `update.rejected`; D-165, T-208) |
| T1070 | Indicator removal (OpenAV's own event log) | 🟡 | service (tamper-evident log) | — | `crates/av-service/tests/tamper.rs` | P9 | Editing, deleting, reordering or truncating records of the OpenAV log, or replacing its anchor, is detected (keyed hash chain + MAC'd anchor, the damaged log sealed, `tamper.log` / `log.tampered`; D-161, T-206); an administrator with the key can still rewrite it while the service is stopped; Windows event logs are not monitored |
| T1218.005 | Mshta | ❌ | behavior | — | — | P4 | LOLBin |
| T1218.010 | Regsvr32 | ❌ | behavior | — | — | P4 | LOLBin |
| T1218.011 | Rundll32 | ❌ | behavior | — | — | P4 | LOLBin |
| T1218.014 | MMC | ❌ | behavior, scan | — | — | P4 | T-19 GrimResource |
| T1140 | Deobfuscate/decode information (certutil) | ❌ | behavior | — (EMU-WX-EXEC and VIRUS-SELF-DECRYPT carry T1140 for code a sample decodes and runs in emulation, D-110, D-118; not the certutil pattern) | — | P4 | |
| T1574.001 | DLL search order / sideloading | ❌ | scan, behavior | — | — | P1/P4 | T-14 (our own binaries); P9: a module planted in our own install directory raises `tamper.binary` (`appeared`, D-176, T-222) — general sideloading detection is still absent |
| T1036.005 | Masquerading: right name, wrong place | 🟡 | scan (names) | NAME-SYSTEM-MASQUERADE, NAME-LOOKALIKE | `names.rs` tests | P1/P4 | static name/path check only; process-level check in P4 |
| T1036.002 | RTLO | ✅ | scan (names), cli | NAME-BIDI-CONTROL | `names.rs` tests, `display_safe` test | P1 | CLI output escapes bidi/control characters |
| T1036.007 | Double extension | ✅ | scan (names) | NAME-DOUBLE-EXT, NAME-PADDED-EXT | `names.rs` tests | P1 | |
| T1036.008 | Masquerade file type | ✅ | scan (filetype) | FT-EXT-MISMATCH | `filetype.rs` tests | P1 | executable/script content behind a document/image extension |
| T1036.008 | Masquerade file type (document/folder icon) | 🟡 | scan (pe resources, icon) | PE-ICON-MASQUERADE | `crates/av-scan/tests/fuzzy_icon.rs` (synthetic PDF-like icon as DIB and PNG; gear, DLL and second-group negatives) | P1.5 WP E | main-icon pHash (largest image, and since D-94 the 48/32 px images of the group) within Hamming 6 of a reference (D-76–D-78); score 25 under the PE cap, Suspicious only with a second source (e.g. NAME-DOUBLE-EXT); the bundled reference set ships **empty**, so real coverage starts with a reviewed set of genuine icon hashes; unsupported icons (interlaced PNG, compressed DIB, > 512 px) are a blind spot (T-124) |
| — | Variants of known families (fuzzy hash) | 🟡 | scan (fuzzy) | FUZZY-TLSH-NEAR, FUZZY-TLSH-FAR | `crates/av-scan/tests/fuzzy_icon.rs`, `fuzzy.rs` tests | P1.5 WP E | TLSH of whole PE/MZ objects (256 B – 32 MiB) against a family list (D-75); not a technique of its own (variant detection); the bundled list ships **empty** |
| T1564.004 | NTFS ADS | 🟡 | fs (streams), cli | — | `av-fs` `finds_named_stream` (Windows-only; passes on the Windows CI runner) | P1 | every named `$DATA` stream is scanned as its own record |
| T1564.006 | Run virtual instance | ❌ | behavior | — | — | P4 | T-29, T-30 |
| T1027.002 | Software packing | 🟡 | scan (pe, emulation), memscan | PE-PACKER-SECTION, PE-HIGH-ENTROPY-CODE, PE-FEW-IMPORTS; emulation: EMU-WX-EXEC (Info, D-112), detections on `<emu-dump:0x…>` children, EMU-UNPACKED-CLEAN (Info, caps the packer indicators); memory: YARA on the unpacked image/regions, MEM-CODE-MODIFIED; capability rules: `CAPA-PACKED-WITH-*` and the other capa packer rules (Info, D-114) | `pe.rs` tests; `crates/av-scan/tests/capabilities.rs`; `crates/av-scan/tests/emulation.rs` (fake worker on every host; real worker on Windows: write → execute EICAR stub, UPX-packed own program as a blocking CI step); `av-memscan` tests; `memscan_acceptance` | P1/P6/P6.5/P7 | static indicators capped at 35; packed-looking `Unknown` PEs are emulated (Windows only, ≤ 4 per file, D-110) and the unpacked image is scanned by the full pipeline; the memory scan sees code after it is unpacked in memory (on-demand only); the static ML vote (Phase 7 WP D, D-130) scores the packed shell and every PE dump as one capped vote (`ML-MALWARE-*`, T-173) |
| T1027 | Obfuscated files or information | 🟡 | amsi, memscan | S-0005, S-0001 (all S-rules via the deobfuscated view); memory: MEM-RELOC-DENSITY (image file relocating an abnormal share of its code) | `av-amsi` fixture tests incl. obfuscated variants of every rule (`obfuscated_variants_still_match`: concatenation, `-f` format strings, `[char]` casts, backticks); `amsi_acceptance` (CI: split/char-code/Base64/IEX obfuscation scanned deobfuscated); `amsi_acceptance` (CI: split/char-code/Base64/IEX obfuscation scanned deobfuscated) | P5 | content is matched as handed to AMSI and in a second, deobfuscated view (D-52); rules split across commands of one session are completed by the session memory; obfuscation built from variables or that never reaches AMSI deobfuscated stays invisible (T-91); 32-bit hosts are not covered (T-87) |
| T1027.010 | Command obfuscation (encoded PowerShell) | 🟡 | behavior | B-0004 | `rule_pack.rs` (synthetic positive/negative streams) | P4 | engine + synthetic tests; Windows sensor + simulator test (`av-sim`, CI acceptance step) |
| T1027.013 | Encrypted/encoded file | 🟡 | scan (archive) | ARCHIVE-ENCRYPTED | `archive/tests.rs`, `eicar_matrix.rs` | P1 | flagged + Partial status (D-21) |
| T1027.001 | Binary padding | 🟡 | scan (engine, carve, pe) | PE-BLOAT (+ every detection on the `<trimmed>` child) | `overlay_carving.rs` (`acceptance_300_mib_zero_padded_pe_on_disk_is_trimmed_and_detected`, threshold/mixed/non-PE negatives, small-cap file tests), `carve.rs` tests, `overlay_carve` fuzz | P1.5 | a PE ending in > 8 MiB of one repeated byte outside its mapped image is rescanned without the padding (never a prefix, never a mapped section, D-58), also above `max_file_size` (backwards read, D-57); PE-BLOAT 10 stays below Suspicious; pseudo-random or multi-byte padding is not trimmed (prefix scan, Partial) (T-99, T-103) |
| T1027.009 | Embedded payloads | 🟡 | scan (engine, carve, pe) | detections on `<overlay:0x…>` children (overlay, embedded PE/zip/7z/RAR/gzip/tar/cab), `<slack:0x…>` (section slack) and `<cert:0x…>` (unverified certificate bytes); PE-SECTION-SLACK (Info) | `overlay_carving.rs` (EICAR appended, embedded zip/PE, both sides of the certificate table, SFX/NSIS/Inno payloads, caps, depth; D-58: inflated raw data, fake/whole-overlay certificate tables, data after the DER blob, multi-entry zip/tar, gzip with trailing data, RAR decoys), `overlay_carve` + `engine_carve` fuzz | P1.5 | data the loader does not map — after the image, section slack, certificate bytes that are not a validated WIN_CERTIFICATE/DER chain — is scanned as its own object and searched for embedded objects, each carved once to its own end (D-55, D-58); installer payloads keep being scanned (D-56); NSIS/Inno/cab payload formats are not unpacked, encrypted overlays need emulation (Phase 6.5) (T-100–T-102, T-105, T-106) |
| T1553.002 | Code signing abuse | 🟡 | sig | SIG-HASH-MISMATCH, SIG-INVALID, SIG-MALFORMED; signer lists (D-64): SIG-SIGNER-BLOCKLIST (decisive, exact SHA-256 thumbprint of a `revoked-malicious` certificate whose signature binds the file), SIG-SIGNER-BLOCKLIST-CLAIMED, SIG-SIGNER-PUA | `av-sig` tests (`signers::tests`), `crates/av-scan/tests/reputation_signers.rs` (synthetic block-listed signer → Malicious, flipped byte → Suspicious, lookalike certificate → no hit; padded inside the certificate table → still Malicious, D-88; decoy certificate → claimed, D-92), fuzz `sig_inspect`, `signer_list_parse`; Windows OS-trust tests run on the Windows CI runner | P1 / 1.5 | SigThief / tampered files via digest mismatch; stolen certificates detectable once their thumbprint is on the block list (shipped list empty in Phase 1.5, §6.5); certificates abused before listing stay undetected statically (T-111–T-115) |
| T1553.005 | MotW bypass | ❌ | scan, device | — | `motw` tests, `motw_parse` fuzz | P3 | MotW parsed and used to raise scan priority only (T-64); no detection of MotW removal yet |
| T1620 | Reflective code loading | 🟡 | memscan | MEM-PRIVATE-EXEC, MEM-EXEC-UNBACKED + YARA over private memory | `av-memscan` unit tests; `memscan_acceptance` (payload decrypted into private RW/RX pages) | P6 | JIT engines own private executable memory too, so the heuristic stays a low-score signal; sleep-obfuscated payloads are missed between callbacks (T-92) |
| T1497 | Virtualization/sandbox evasion | ❌ | behavior, detonation | — | — | P4/P11 | Phase 11 (D-185): CAPE's own anti-evasion signatures arrive as `DETONATE-SIG-*`, but an evasive sample simply yields an empty report; detonation never clears a finding (T-237). The local Windows Sandbox backend (D-420..D-426) is just as evadable (T-460) |

### TA0006 Credential Access

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1003.001 | LSASS memory | ❌ | behavior | — | — | P4 | |
| T1555.003 | Browser credentials (infostealer) | ❌ | behavior | — | — | P4 | T-33 Recall |
| T1552.001 | Credentials in files | ❌ | behavior | — | — | P4 | T-32 |
| T1056.001 | Keylogging | ❌ | behavior, agent | — | — | P4 | |

### TA0007 Discovery

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1518.001 | Security software discovery | ❌ | behavior | — | — | P4 | |
| T1046 | Network service discovery | 🟡 | behavior | B-0010 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P8 | remote-administration ports on ≥ 10 distinct hosts |

### TA0008 Lateral Movement

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1021.002 | SMB / Windows admin shares | 🟡 | behavior | B-0011, B-0012 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P8 | remote service/task creation; executables written to `C$`/`ADMIN$`/hidden shares; T-31 |
| T1021 | Remote services (sweep) | 🟡 | behavior | B-0010 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P8 | ≥ 10 distinct hosts on 135/139/445/3389/5985/5986 within 60 s (`distinct`, D-134); established connections only |
| T1210 | Exploitation of remote services (worm sweep) | 🟡 | behavior, net | B-0010; exposure `EXPOSURE-SMB1-SERVER`, `EXPOSURE-SMB1-CLIENT`, `EXPOSURE-RDP-NO-NLA` | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI); `exposure.rs`, `net_windows` (Windows CI) | P8, NET | the sweep, not the exploit; `av-cli net exposure` reports wormable settings passively (D-407) · T-457 |
| T1570 | Lateral tool transfer | 🟡 | behavior | B-0012 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P8 | to administrative or hidden shares only |
| T1219 | Remote access software (RMM) | ❌ | behavior | — | — | P4 | T-23 |

### TA0009 Collection

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1115 | Clipboard data | ❌ | agent | — | — | P4 | crypto address replacement |
| T1113 | Screen capture | ❌ | behavior | — | — | P4 | T-33 |
| T1005 | Data from local system | ❌ | behavior | — | — | P4 | |
| T1560 | Archive collected data | ❌ | behavior | — | — | P4 | |

### TA0011 Command and Control

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1071 | Application layer protocol (known C2 addresses) | 🟡 | net | `cidr` list entries (operator-supplied, D-401) | `crates/av-cli/tests/net.rs`; `net_windows` (Windows CI) | NET | connections per process from ETW and captured flows; `Network` cap 60, never decisive; `av-cli net watch` only (not yet in the service) · T-450, T-451, T-456 |
| T1071.001 | Web protocols | 🟡 | net | `domain` / `domain-suffix` entries matched against the TLS SNI | `crates/av-cli/tests/net.rs`; `net_windows` (Windows CI) | NET | SNI only; domain fronting and LLM APIs not covered · T-450 |
| T1071.004 | DNS | 🟡 | net | `domain` / `domain-suffix` entries matched against DNS queries (per process, DNS-Client ETW) and answers (capture) | `crates/av-cli/tests/net.rs`; `net_windows` (Windows CI) | NET | list matching, not tunneling detection; DoH/DoT not seen · T-456 |
| T1573 | Encrypted channel (known C2 TLS clients) | 🟡 | net | `ja3` / `ja4` entries | `fingerprint.rs` (specification vectors); `net_windows` (Windows CI) | NET | TLS over TCP only, no QUIC; fingerprints collide across programs sharing a TLS library · T-450, T-456 |
| T1102 | Web service (Telegram/Discord) | ❌ | behavior | — | — | P4 | |
| T1105 | Ingress tool transfer | 🟡 | behavior | B-0006 | `rule_pack.rs` (synthetic positive/negative streams) | P4 | engine + synthetic tests; Windows sensor + simulator test (`av-sim`, CI acceptance step); certutil/bitsadmin only |

### TA0010 Exfiltration

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1567 | Over web service | ❌ | behavior | — | — | P4 | |
| T1048 | Alternative protocol | ❌ | behavior | — | — | P4 | |

### TA0040 Impact

| Technique | Name | Status | Module | Rule | Test | Plan | Note / T-xx |
|---|---|---|---|---|---|---|---|
| T1486 | Data encrypted for impact | 🟡 | behavior + ransom (P8, `av-ransom`) | B-0005, `RANSOM-FILE-BURST`/`-CONTENT`/`-EXTENSION`/`-NOTE`/`-CANARY`/`-SPREAD` | `detect.rs` unit tests; `ransom_acceptance.rs` (Linux: detect → stop → byte-identical rollback, also slow/Base64/random-extension/AppData); `negative_workloads.rs`; Windows ETW variant in the CI step "Ransomware guard acceptance (ETW)" | P4/P8 | two independent indicators convict (D-138); opt-in suspend/terminate, image quarantine, WFP block, tree rollback with the last-writer rule (D-144..D-147); Windows CI run of the new step outstanding; gaps: SMB/mapped-share writers, memory-mapped writes, first-sight capture race (D-149, T-180..T-195); since D-439 canaries are on by default and the first canary change convicts an untrusted, non-interpreter writer (`GUARD-CANARY-WRITER`, T-478), and the minifilter denies a convicted (frozen) process its further file changes in enforce mode (D-441) |
| T1490 | Inhibit system recovery (vssadmin) | 🟡 | behavior; ransom guard (P13) | B-0002, `GUARD-ELEVATED-UNKNOWN` | `rule_pack.rs` (synthetic positive/negative streams); guard unit tests; `windows_guard.rs` (Windows CI) | P4/P13 | engine + synthetic tests; Windows sensor + simulator test (`av-sim`, CI acceptance step); `vssadmin list shadows` is a negative test; since D-436 an untrusted program running elevated is convicted at its first shadow-copy deletion (B-0002) or boot-configuration change (B-0007), T-477; since D-456 the guard acts on an early copy of each complete ETW process start, ahead of the sensor's 3 s reordering holdback |
| T1490 | Inhibit system recovery — recovery after the fact | 🟡 | ransom (recovery assistant) | — | `av-ransom` `recovery_undelete.rs`, `av-cli` `recover.rs`; `recover_windows.rs` (Windows CI: shadow round trip, raw undelete) | P8 | WP E: surviving shadow copies listed and copied out, deleted originals undeleted when their clusters are free, offline family hint; never promises recovery (T-196, D-150..D-153) |
| T1485 | Data destruction | ❌ | ransom | — | — | P8 | T-12 (against us) |
| T1561.002 | Disk structure wipe (raw disk write) | 🟡 | behavior | B-0007 | `rule_pack.rs` (synthetic positive/negative streams); `pack2_acceptance` (Windows CI) | P8 | `file_write` on a physical disk device; pass-through IOCTLs and kernel writers are not seen (T-177) |
| T1561.002 | Disk structure wipe — detection and repair after the fact | 🟡 | boot | — | `av-boot` `tests/boot.rs` (bad CRCs, tampered MBR, restore round trip, geometry refusal) | P8 | WP F: `boot check` finds wiped/tampered MBR, GPT copies and boot areas; `boot restore` repairs disk images; live repair is Phase 9/10 (D-157) |
| T1561.002 | Disk structure wipe — prevention in kernel mode | 🟡 | driver (disk filter) | — | `av-driver-logic` `disk` tests; `disk-acceptance.ps1` (CI job `driver-load`, enforce refuses `av-sim raw-disk`) | P13 | WP 6 (D-444): user-mode writes to the first MiB, layout controls and SCSI/ATA pass-through writes/wipes refused in enforce mode; adapter pass-through, backup GPT and kernel writers pass (T-480) |
| T1496 | Resource hijacking (miner) | ❌ | behavior | — | — | P4 | |
| T1499 | Endpoint DoS | ❌ | service | — | — | P9 | T-37 |

## Addendum (HydraDragon) — proposed coverage changes

> Source: review of the HydraDragonAntivirus project (2026-11-28). **Proposal — awaiting approval;** nothing below changes accepted decisions or the phase order. Details: `docs/PLAN_ADDENDUM_HYDRADRAGON.md`. None of these rows are implemented; they would change the status column only once built and tested.

| Technique | Name | Today | Proposed by | Phase | Planned test |
|---|---|---|---|---|---|
| T1027.002 | Software packing | 🟡 (emulation unpacking + rescan implemented in Phase 6.5 WP C, D-110; see the Defense Evasion table) | H-12/H-14 emulation unpacking + rescan | 6.5 | UPX-packed own harmless program (`upx_packed_test_program_unpacks_clean`, Windows CI); packed clean fixture stays clean (`unpacked_clean_caps_only_the_packer_indicators`); the entry-point run is kept when decoy infector candidates exist and an incomplete emulation lowers nothing (D-246: `decoy_candidates_do_not_replace_the_entry_point_run`, `incomplete_emulation_does_not_cap_the_packer_indicators`) |
| T1027.001 | Binary padding | 🟡 (implemented in Phase 1.5 WP A, D-57; see the Defense Evasion table) | H-9a trailing-padding trim + rescan | 1.5 | 300 MiB zero-padded PE fixture |
| T1036.008 | Masquerade file type (icon) | 🟡 (implemented in Phase 1.5 WP E, D-76–D-78; reference set ships empty; see the Defense Evasion table) | H-8 icon pHash | 1.5 | EXE with document icon fixture (`pdf_like_icon_as_dib_and_png_is_a_masquerade_but_clean_alone`) |
| T1553.002 | Code signing (stolen certs) | 🟡 (Authenticode validity; signer block/PUA lists implemented in Phase 1.5 WP C, D-64; see the Defense Evasion table) | H-5 signer block/PUA lists | 1.5 | test-cert block-list fixture (`block_listed_signer_is_malicious_on_the_pure_path`) |
| T1055.012 | Process hollowing | ❌ | H-21 staged rule (suspend → write → set context → resume) | 4 | harmless hollowing simulator on own child |
| T1490 | Inhibit system recovery | 🟡 (B-0002, see the Impact table) | H-22 process-tree rule (`vssadmin delete shadows`) | 4 | simulator invoking a harmless `vssadmin list` variant |
| T1565.001 / T1562.001 | Hosts-file tampering (block AV/update domains) | ❌ | H-24 hosts baseline + change rule | 4 | test entry in a VM |
| T1547.001 / T1546.012 | Run keys / IFEO persistence | 🟡 / ❌ (B-0003 for Run keys) | H-24 registry persistence checks | 4 | VM test keys |
| T1059.001 / T1059.007 | PowerShell / JavaScript obfuscation | 🟡 / ❌ (AMSI deobfuscated view, S-rules) | H-20 tokenizer/AST folding | 5 | obfuscated harmless test scripts |
| T1071.001 / T1573 | C2 over web / encrypted channel | ❌ | H-25 JA3 + CIDR lists (weak signal) | network sub-phase | pcap-free unit tests on ClientHello bytes |
| T1554 (file infector) | Virus infecting PE hosts | 🟡 (H-13 candidate finder + emulation implemented in Phase 6.5 WP E, D-117..D-119; see the Persistence table) | H-13 EPO candidate + emulation | 6.5 | in-memory testkit "infected" hosts instead of an executable simulator (`infected_hosts_self_decrypt_and_are_detected`, `real_worker_detects_infected_hosts` on Windows) |
