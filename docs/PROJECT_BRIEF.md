> **Original project brief. Where it conflicts with `docs/DECISIONS.md`, DECISIONS wins.**
> Operational rules for Claude Code live in the root `CLAUDE.md`.
> In short: the project name is **not** "Kalkan" (the name is undecided; the temporary crate prefix is `av-`); no Python (ML training is in Rust, `crates/av-train`);
> C/C++ only as a side component; target CPU baseline x86-64-v1; primary target Windows 10 22H2;
> documentation, code comments and agent communication are in English (D-23).

# KALKAN (placeholder name) — Windows Antivirus / EDR Project in Rust

> "Kalkan" was a placeholder name used when this brief was written. It is **not** the product name;
> the name is still undecided (D-09; since D-96 the product is named **OpenAV**). Crates use the temporary prefix `av-`.

> This file is the project's master brief. Read it first in every session.

---

## 1. Goal

We are building a layered antivirus/EDR for Windows 10/11 (x64), written in Rust:

- **Scan engine**: hash signatures + YARA-X rules + file type analysis + archive extraction + PE parsing + Authenticode verification
- **Real-time protection**: user-mode first (USN journal / ReadDirectoryChangesW), then a minifilter driver
- **Behavioral / heuristic monitoring**: process, file, registry, network, DNS and image-load events via ETW (ferrisetw); rule engine; process tree; risk score
- **Trainable ML**: EMBER-style static features → LightGBM training in Python → ONNX → inference in Rust with `ort`
- **Memory scanning**, **AMSI provider**, **ransomware protection and rollback**, **quarantine**, **self-protection**, **signed updates**

This is a hobby project, but the engineering standard is serious: secure, tested, documented.

---

## 2. Working rules (for Claude Code)

1. **Plan first, then code.** At the start of every phase write a short plan and wait for the maintainer's approval. Always ask before any step that involves a kernel driver, changes a system setting, installs a service or deletes files.
2. **Stick to the phases** (see Section 8). Do not move on to the next phase before the current one is finished and its acceptance criteria are met.
3. **The lists in this document are not exhaustive.** For every module answer the following questions and add the answers to `docs/THREAT_MODEL.md`:
   - How does an attacker **bypass** this feature?
   - How does an attacker **use this feature against us** (weaponize it)?
   - How can this feature **malfunction** (false positive, crash, hang, data loss, slowness)?
   - Which source does this feature **leave blind** (network share, USB, cloud folder, another user, another session)?
4. Maintain a **MITRE ATT&CK (Windows matrix)** coverage map: `docs/COVERAGE.md` — for every technique: detection present / partial / absent, which module, which rule, which test.
5. **Never run real malware on the host machine.** For testing use EICAR, harmless simulators we write ourselves, and an isolated virtual machine (Section 7).
6. Every PR/commit: `cargo fmt`, `cargo clippy -- -D warnings` and `cargo test` must pass.
7. If something is unclear, do not guess — ask. But for small, reversible decisions make a reasonable assumption and note it down.

---

## 3. Architecture (Cargo workspace)

> Note: the crate names below are the original `kalkan-*` names from the brief; they are now `av-*` (D-09).

```
kalkan/
├─ crates/
│  ├─ kalkan-core        # shared types: Verdict, RiskScore, Event, Config, error types
│  ├─ kalkan-scan        # hash DB, YARA-X, file type (magic), archive extraction, PE/ELF parsing (goblin), UPX unpacking
│  ├─ kalkan-sig         # Authenticode: WinVerifyTrust + catalog (CryptCATAdmin*), certificate metadata, risk inputs
│  ├─ kalkan-ml          # feature extraction + ONNX inference (ort)
│  ├─ kalkan-behavior    # ETW consumer, event normalization, process tree, rule engine, scoring, response
│  ├─ kalkan-memscan     # process memory scanning (VirtualQueryEx/ReadProcessMemory + YARA-X)
│  ├─ kalkan-amsi        # AMSI provider DLL (COM)
│  ├─ kalkan-ransom      # canary files, entropy/magic monitoring, pre-write backup, rollback
│  ├─ kalkan-quarantine  # encrypted quarantine, metadata, restore (handle-based)
│  ├─ kalkan-device      # USB/removable media, ISO/VHD mounting, new HID device monitoring
│  ├─ kalkan-update      # Ed25519-signed update packages (signature DB, YARA, model)
│  ├─ kalkan-worker      # low-privilege (AppContainer) parsing worker
│  ├─ kalkan-service     # Windows service, orchestration, secure named-pipe IPC, watchdog
│  ├─ kalkan-cli         # command-line tool
│  └─ kalkan-llm         # (optional, late phase) LLM analysis of behavior reports — NOT the sole decision maker
├─ driver/               # minifilter (windows-drivers-rs) — late phase, test-signing VM only
├─ rules/                # YARA rules + behavior rules (TOML/YAML, ATT&CK-tagged)
├─ training/             # Python: EMBER2024 features, LightGBM training, ONNX export, evaluation
├─ simulators/           # HARMLESS test simulators (see Section 7)
├─ fuzz/                 # cargo-fuzz targets
└─ docs/                 # ARCHITECTURE.md, THREAT_MODEL.md, COVERAGE.md, RULES.md, TESTING.md
```

**Decision logic:** No layer decides on its own. Every layer produces a **signal + confidence**; `kalkan-core` combines them into a **clean / suspicious (watch) / block** verdict. The reason for the verdict is always logged (explainability).

**Core crates:** `yara-x`, `goblin`, `windows` (Win32 API), `ferrisetw`, `ort`, `ed25519-dalek`, `sha2`, `serde`, `tracing`, `tokio` (inside the service, if needed), `windows-drivers-rs` (driver/ only).

---

## 4. Entry points — where does the threat come from? (cover all of them)

- **Internet downloads**: Mark-of-the-Web (Zone.Identifier ADS) must be read; for containers that break MotW (ISO, VHD, IMG, 7z, some ZIP tools) we must carry the tag ourselves.
- **E-mail attachments**: Office macros, OneNote, LNK, CHM, HTA, HTML smuggling, password-protected archives.
- **USB / removable media**:
  - Automatic scan on insertion (device arrival notification); ignore/flag autorun.inf
  - The "files were hidden and replaced by shortcuts with the same names" trick (hidden folder + LNK)
  - **Malware copying itself to USB** (spreading): flag the process that writes exe/lnk/script files to removable drives
  - **BadUSB / HID attack**: if a new "keyboard" device is plugged in and immediately types at non-human speed, warn/block
  - Extra suspicion score for files executed directly from USB
- **Network shares (SMB)**: ransomware on another machine can encrypt our share — no malicious process is visible locally (the writer is "System"/the SMB server). Detect via file activity in shared directories + remote session information. Also bulk encryption from our machine to network drives.
- **Cloud sync folders** (OneDrive, Google Drive, Dropbox): reading placeholder files triggers a download — check the attribute; sync carries ransomware to the cloud as well.
- **Browser**: malicious extensions, downloaded files, **infostealers** (a non-browser process reading the browser's cookie/password database).
- **Developer tools / supply chain**: npm/pip/cargo install scripts, a legitimate signed updater dropping a new binary.
- **Remote access tools**: AnyDesk/TeamViewer/RDP abuse, unexpected new RMM installation.
- **Fileless attacks**: PowerShell, WMI, payloads stored in the registry, LOLBins.
- **Clipboard hijacking**: processes that replace a copied crypto address.
- **Keylogger / screen recording**: global hooks (SetWindowsHookEx), raw input, frequent screen capture.
- **Crypto miners**: sustained high CPU/GPU + mining pool connections.
- **Exfiltration**: Telegram/Discord webhooks, paste sites, unexpectedly large outbound traffic, DNS tunneling.
- **All persistence points**: Run/RunOnce, Startup folder, scheduled tasks, services, WMI subscriptions, COM hijacking, IFEO, AppInit_DLLs, Winlogon, BITS jobs, browser extensions, Office add-ins.
- **Boot/firmware**: out of scope, but Secure Boot status and loading of vulnerable drivers (Microsoft vulnerable driver blocklist) should be checked.
- **AI-assisted malware**: unsigned processes/scripts that connect to LLM APIs at runtime (Gemini, OpenAI, HuggingFace, local Ollama :11434); prompt texts and API keys embedded in binaries (via YARA).

---

## 5. Evasion techniques — how does the attacker hide?

Design a detection/mitigation for each one and write it into COVERAGE.md:

- LOLBins (rundll32, mshta, certutil, regsvr32…): look at the **command line + process chain**, not the file
- DLL sideloading: unsigned DLL next to a signed exe
- Right name, wrong place (`svchost.exe` in AppData), homoglyph names (`svch0st.exe`)
- Unicode RTLO, double extension, extension with spaces
- NTFS: ADS, 8.3 short names, `\\?\` prefixes, junction/symlink/hardlink, case sensitivity → **the file ID and the handle are authoritative, not the path**
- TOCTOU: the file changes between scan and execution → scan through a locked handle at open time
- Packing/encryption: entropy, import table, section anomalies; unpacking known packers; **memory scanning** (the decrypted form)
- Process injection / hollowing / reflective loading: RWX memory, remote thread, image-vs-memory mismatch
- Sandbox/VM detection, long sleeps, waiting for user interaction, geo/language checks
- Giant file inflation (to exceed scanner limits)
- Nested archives, zip bombs
- Ransomware that encrypts partially/intermittently (entropy rises only slightly), slow encryption, splitting the work across multiple processes, encrypting with a legitimate tool (BitLocker, 7-Zip) → **magic byte corruption + cumulative counters**
- Adversarial padding against ML (adding benign strings/imports/sections) → ML is a single vote
- Polymorphic / LLM-driven self-rewriting code → behavior and network signals
- Valid but stolen/purchased certificates, signature padding (CVE-2013-3900), copied signatures (SigThief)
- Relying solely on user-mode telemetry (ETW/AMSI can be patched)

---

## 6. Attacks on the antivirus itself, and our own mistakes

**Self-protection:**
- Process/service termination, driver unload, killing from the kernel via BYOVD → watchdog, ObRegisterCallbacks (in the driver phase), ACLs, tamper alarm
- AMSI/ETW memory patching → integrity checks, kernel-side sources
- Abuse of the exclusion list and settings → ACL + signed configuration + change alarm
- **Parser vulnerabilities** (the AV is SYSTEM!) → parsing happens with low privilege inside `kalkan-worker`; size/time/depth limits; fuzzing; `unwrap`/`expect` forbidden in service code (clippy lint)
- **Weaponizing the AV** (quarantine deleting system files via a junction — SafeBreach "Aikido" research) → all file operations go through handles without following reparse points, with path verification after opening
- Queue overflow through an event flood → events are never dropped silently; fail-open/fail-closed is configurable and logged
- Update channel takeover → Ed25519 signature, version rollback protection (rollback attack)
- Fake client on IPC → named pipe ACL + client process verification
- Log deletion/modification → tamper-evident log with a hash chain

**Our own mistakes:**
- Quarantining a system file because of a false positive → do-not-touch list (Windows components, catalog-signed Microsoft files), one-click undo
- Mass crash caused by a bad content update (CrowdStrike, July 2024) → staged rollout, validation before load, automatic fallback to last known good version, minimal kernel code
- The minifilter intercepting our own reads → exclude our own process, deadlock tests
- Performance → cache keyed on file ID + USN, do not rescan unchanged files
- Conflict with Defender → "passive mode" in the early phases (detection + reporting only)
- Multiple users / sessions, network drives, locked files, long paths
- Privacy (data protection law, e.g. KVKK/GDPR) → no file or content is sent to the cloud/an LLM without explicit consent

---

## 7. Test strategy

- **EICAR** test file (scan, inside an archive, inside a nested archive, inside an ADS, on USB)
- **Harmless simulators** (`simulators/`): programs that run only in their own test directory and modify only the fake files they created themselves — e.g. "fake ransomware" (reversibly XORs dummy files in the test folder), "fake persistence" (adds/removes a harmless Run key), "fake USB spreading". Every simulator contains a safety lock (e.g. `--i-am-in-a-vm` + a test directory check).
- **Atomic Red Team** tests — in the isolated VM only
- **ML**: training/evaluation with EMBER2024 feature vectors (no need to download real binaries); a separate report on the challenge set and on new families
- **False positive set**: a clean Windows installation + common software (browsers, Office, gaming platforms, developer tools) is scanned and the FP rate is reported
- **Fuzzing**: a cargo-fuzz target for every parser
- **Performance**: file open latency, CPU/RAM measurements

---

## 8. Roadmap (phases and acceptance criteria)

| Phase | Content | Acceptance criterion |
|---|---|---|
| 0 | Workspace, CI (fmt, clippy, test, cargo-deny, cargo-audit), ARCHITECTURE/THREAT_MODEL/COVERAGE skeletons | Empty crates compile, CI is green |
| 1 | CLI scanner: hash DB + YARA-X + magic + archives (with limits) + PE analysis + Authenticode + risk score + JSON report | EICAR is caught in every variant; no FPs in a System32 scan |
| 2 | Quarantine + restore (encrypted, handle-based, junction-protected) | The junction attack test fails (i.e. we are protected) |
| 3 | User-mode real-time: USN journal watcher, MotW, USB arrival scan, ISO/VHD mounting | A newly downloaded/copied EICAR is caught within seconds |
| 4 | ETW behavior engine: process tree, rules (ATT&CK-tagged), scoring, process termination | All simulators are detected |
| 5 | AMSI provider | An obfuscated PowerShell test script is scanned in its deobfuscated form |
| 6 | Memory scanner | A test payload decrypted in memory is caught by YARA |
| 7 | Static ML: training pipeline + ONNX inference + calibrated thresholds | Reported AUC, FP rate, latency |
| 8 | Ransomware protection: canaries, entropy/magic, pre-write backup, rollback, SMB share monitoring | The effect of the fake ransomware simulator is fully rolled back |
| 9 | Service, watchdog, self-protection, signed updates, tamper-evident log | Tamper tests raise alarms |
| 10 | Minifilter driver (test-signing VM only): pre-execution blocking, handle protection | Stable in the VM; clean after uninstall |
| 11 | Sandbox detonation + optional LLM analyst (prompt-injection resistant, single vote) | Reports and votes are logged |
| 12 | UI (Tauri tray application), notifications, settings | — |
