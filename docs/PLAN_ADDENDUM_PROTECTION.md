# Plan addendum — protection goals (2026-11-29)

> Maintainer requests recorded for later phases (D-100). Each item is researched with primary
> sources when its phase starts, gets the four threat-model questions in `docs/THREAT_MODEL.md`,
> an acceptance test and Windows CI before it counts as done. Kernel-driver items still need the
> maintainer's go-ahead at the start of Phase 10 (CLAUDE.md §5).

## P-1 ELAM, Antimalware-PPL and ETW Threat-Intelligence (Phase 10)

Goal: an Early-Launch Anti-Malware driver, the service running as a protected process
(`PROTECTION_LEVEL_ANTIMALWARE_LIGHT`) and consuming `Microsoft-Windows-Threat-Intelligence`
(memory allocation/protection changes, APC/thread injection, process memory reads).

- First step of Phase 10: research with Microsoft documentation whether ELAM, PPL-AM (via the ELAM
  certificate resource and `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`) and ETW-TI can be built and
  run in a **test-signing VM** with our own test certificate, and record the exact requirements.
- If feasible: prototype all three in the test-signing VM; the code is ready for production signing.
- Production on user machines requires Microsoft's signing for ELAM and membership in the Microsoft
  Virus Initiative (MVI); turning test signing off does not help (then only Microsoft-signed drivers
  load). Record the MVI criteria; until then release builds run without them and say so.
- Supersedes the "out of scope" part of D-14 for prototyping.

## P-2 Ransomware: prevention, rollback and recovery (Phase 8)

- **While it happens (product installed):** canary files, per-process write/rename/entropy counters
  (P-VK-7/8), pre-write backup of user files touched by unknown processes (bounded cache), process
  stop (opt-in) and **rollback** of every file the process tree changed (P-VK-10). Acceptance from
  the brief: the effect of the fake ransomware simulator is fully rolled back.
- **After the fact (encrypted before installation or while unprotected):** a recovery assistant that
  never promises decryption of strong cryptography: Volume Shadow Copies still present, NTFS undelete
  of original files that ransomware deleted after writing encrypted copies (only while not
  overwritten), offline identification of the family from ransom notes / extensions / file markers,
  and pointers to known free decryptors (e.g. the No More Ransom project — terms checked before
  linking or bundling anything).
- Limits stated plainly: without backups, shadow copies, a flaw in the ransomware or a public
  decryptor, encrypted files cannot be recovered.

## P-3 MBR / GPT / VBR / UEFI boot protection (Phases 8–10)

Threats: MBR/VBR overwriters (MEMZ, Petya/NotPetya-style), boot-kits and ESP tampering
(BlackLotus-style), firmware implants.

- **User mode (Phase 8/9):** baseline hashes and a protected backup of the MBR/GPT headers, VBRs and
  the EFI System Partition boot files; the behaviour rule for raw-disk writes (P-VK-2) with the
  process stopped on a positive match (opt-in); automatic or guided restore of the boot sectors from
  the backup (admin); ESP scanning with YARA/hash lists; reporting Secure Boot state, revocation
  (dbx) status and Measured Boot data.
- **Kernel mode (Phase 10):** blocking raw writes to boot sectors needs a disk/volume filter driver
  (a file-system minifilter does not see raw disk I/O). The earlier rejection of this item for the
  roadmap (P-VK-10 / addendum V-12) is reopened as a Phase 10 proposal at the maintainer's request.
- Firmware (SPI flash) implants are out of reach for an AV without vendor support; only detection
  of their effects and reporting.

## P-4 USB-borne threats (Phase 3 extension, Phase 8/9)

Already implemented (Phase 3): device arrival scan, MotW, USB tricks (hidden files, LNK masquerades,
autorun remnants). Planned:

- **Infection from USB:** scan new removable media on arrival (bounded, priority queue), block or
  warn on execution from removable media of unknown executables (Phase 10 pre-execution blocking).
- **Infection to USB (spreading):** behaviour rule — a process writing executables, LNK files,
  `autorun.inf` or hiding original files on removable drives; optional write protection for
  removable media by policy.
- BadUSB/HID injection (Rubber Ducky): keystroke-timing heuristics in the per-session agent
  (Phase 9 `av-agent`, from the brief); firmware-level BadUSB itself cannot be detected from the host.

## P-5 Network worms and lateral movement (Phase 4 rules, Phase 9, network sub-phase)

- Behaviour rules (Phase 8 rule pack 2): one process connecting to many hosts on SMB/RPC/WinRM/RDP
  ports, remote service creation and scheduled tasks (PsExec-style), WMI process creation on remote
  hosts, writes to admin shares (`C$`, `ADMIN$`), credential-dumping precursors (LSASS access — with
  ETW-TI in P-1).
- Exposure checks: SMBv1 enabled, missing patches for wormable vulnerabilities (EternalBlue/
  BlueKeep-class) reported as findings (passive; no patching by the AV).
- Network telemetry sub-phase (after Phase 9, D-50): JA3/JA4-client, DNS, CIDR lists; containment of
  a process (block its network access through the Windows Filtering Platform) as an opt-in response.
- SMB share monitoring for ransomware on shares is part of Phase 8 (brief).

## P-6 Stopping a running threat and undoing its changes (Phases 8–10)

Today OpenAV is passive (D-41): it detects and reports running threats (behaviour engine, AMSI,
memory scanner) but does not stop them; the optional `--terminate` response planned in Phase 4 is
not implemented yet.

- **Stop (Phase 8, opt-in; then the default response policy of P-VK-1 in Phase 9):** suspend or
  terminate the whole process tree of a Malicious verdict through handles checked against
  PID + creation time (never a reused PID), never system-critical or protected processes, every
  action logged; block its network access (WFP, P-5); quarantine its image (P-VK-9). With the
  Phase 10 driver: block its new child processes and file writes while the decision is pending.
- **Undo (remediation journal):** from the moment a process tree is under suspicion, the journal
  records what it changed, keyed by `ProcessKey`, so the changes can be reverted after a verdict:
  - files: created files removed or quarantined, modified/deleted user files restored from the
    pre-write backup (P-2), renamed files renamed back;
  - registry: the previous value of every key/value it set or deleted (persistence points first:
    Run/RunOnce, services, IFEO/AppInit/Winlogon, COM hijack keys, scheduled tasks, startup
    folders, WMI event subscriptions, browser policies), restored on undo. User-mode ETW reports a
    registry write only after it happened and without the old data, so Phases 8/9 use a baseline
    of the persistence points (snapshot + diff) and restore from it; the Phase 10 driver's registry
    callback (`CmRegisterCallbackEx`) can capture the old value before the change for a precise undo;
  - system settings it changed (firewall rules, Defender exclusions, hosts file, proxy settings,
    accounts) detected by diff against the baseline and reverted with confirmation.
- **Limits stated plainly:** changes made before OpenAV was installed or while it was not running
  can only be found by comparing with known-good defaults (scan for persistence), not undone from a
  journal; anything a kernel-mode attacker did is out of reach.
- Acceptance: a harmless simulator (VM lock, `--undo`-style) creates a Run key, a scheduled task, a
  service entry, a hosts-file line and modifies/creates files; OpenAV stops it and the remediation
  restores every item, verified item by item; nothing outside the simulator's changes is touched.
