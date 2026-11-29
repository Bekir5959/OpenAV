# Phase 8 Plan — Ransomware protection, rollback and active response

> Acceptance (`docs/PROJECT_BRIEF.md` §8): **the effect of the fake ransomware simulator is fully
> rolled back.** Inputs: brief §8 (canaries, entropy/magic, pre-write backup, rollback, SMB share
> monitoring), the accepted VIRUSKOV items P-VK-1 (b), P-VK-2, P-VK-3, P-VK-7…P-VK-11 (D-71) and the
> maintainer's protection goals P-2, P-3 (user-mode part), P-5 (rules) and P-6 (D-100, D-101).
> Passive mode (D-41) stays the default; every action that stops, quarantines or restores is opt-in
> until the response policy of P-VK-1 is in place.

## 1. Work packages

| WP | What | Crate |
|---|---|---|
| 0 | **Behaviour rule pack 2** (P-VK-11): raw-disk write rule (P-VK-2, after a sensor spike on the Windows runner), vulnerable-driver service/load rules (P-VK-3, LOLDrivers data with attribution), USB spreading, lateral movement (P-5); each rule with positive and negative tests and a harmless simulator (P-VK-12) | `rules/behavior`, `av-behavior`, `av-sim` |
| A | **Detection** (P-VK-7/8): per-process and per-tree counters of distinct files modified/renamed/deleted, keyed by file identity, at several time horizons plus cumulative counters (slow encryption), weighted features (user data, extension changes, magic-number changes, entropy as a newtype with its unit pinned by a test, ransom-note patterns), canary files in user folders, all local volumes and mapped shares; signals from source `Ransom`, two independent indicators required before a Malicious verdict (D-46) | `av-ransom` |
| B | **Pre-write backup** (P-2): bounded copy-on-first-write cache of user files touched by unknown processes, keyed by file ID; quota, eviction counted (never silent), encrypted at rest like quarantine | `av-ransom`, `av-fs` |
| C | **Response** (P-VK-1 (b), P-VK-9, P-6): opt-in suspension/termination of the process tree (PID + creation time, never system-critical/protected processes), network block (WFP, opt-in), quarantine of the attacker's image (never victim files, never system/interpreter/trusted images); `plan_response(verdict, facts)` in `av-core`: trust only softens irreversible actions | `av-core`, `av-ransom`, `av-cli` |
| D | **Rollback and remediation journal** (P-VK-10, P-6): per process tree (key + root + creator recorded at write time), restore files from the backup, remove created files, revert renames; registry and settings via a baseline of persistence points (Run/RunOnce, services, IFEO/Winlogon, COM keys, scheduled tasks, startup folders, WMI subscriptions, hosts, firewall, Defender exclusions) — snapshot, diff, restore with confirmation; last-writer rule so rollback can never destroy newer legitimate changes | `av-ransom` |
| E | **Recovery assistant** (P-2): Volume Shadow Copy listing/restore, NTFS undelete of originals deleted after encryption (only unallocated, not overwritten), offline family identification (notes, extensions, markers), pointers to free decryptors (terms checked first); never promises decryption | `av-ransom`, `av-cli` |
| F | **Boot-record protection, user mode** (P-3): baseline and protected backup of MBR/GPT headers, VBRs and EFI System Partition boot files; restore on raw-disk write detection (opt-in); ESP scan; Secure Boot / dbx state report | `av-ransom` or a new `av-boot`, `av-cli` |

Phase 8 runs in the foreground CLI (`av-cli guard`); the volume-wide always-on sensor belongs to the
Phase 9 service (D-41). A real pre-write hook needs the Phase 10 driver; until then the backup is
taken on the first observed write (USN/ETW) of an unknown process, which is documented as a gap.

## 2. Tests and acceptance

- **Acceptance simulator** (`av-sim ransom-sim`, VM lock, test directory only, never real
  encryption keys leaving the process): encrypts copies of generated test files with a random key,
  renames them, drops a ransom note, also slowly (one file per minute) and on a mapped share; OpenAV
  detects it, stops it (opt-in flag) and rolls back every file byte-identically; nothing outside the
  test directory is touched.
- Remediation simulator (P-6): Run key, scheduled task, service entry, hosts line, created/modified
  files → all restored, item by item.
- Negative: compilers, archivers, photo/video editors, backup tools, database files, git checkouts,
  cloud sync clients do not trigger Malicious (scripted workloads), the System32 calibration stays
  0/0.
- Fuzz targets for every new parser (ransom-note patterns, persistence snapshots, boot-record
  parsers, VSS metadata where parsed).

## 3. Threat-model questions (to be written into THREAT_MODEL.md)

Evasion: slow or intermittent encryption, partial-file encryption, renaming without extension
changes, encryption through a trusted process (LOLBin) or memory-mapped writes (needs Phase 10),
deleting the backup cache, killing the agent. Weaponization: rollback abused to destroy newer data
(last-writer rule), canaries leaking information, response actions turned against legitimate
software (opt-in, protected-process list, logging). Failure: false positives on bulk editors and
backup tools, cache quota exhaustion (counted, never silent), restore conflicts. Blind spots:
changes before installation, kernel-mode attackers, network shares on other machines, firmware.

## 4. Process

One agent per work package (0 → A+B → C+D → E → F), each with its tests and Windows CI. Per D-95 the
independent audit covering Phases 6.5, 7 and 8 runs when Phase 8 is complete.
