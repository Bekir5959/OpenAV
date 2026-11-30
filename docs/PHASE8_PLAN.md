# Phase 8 Plan — Ransomware protection, rollback and active response

> Acceptance (`docs/PROJECT_BRIEF.md` §8): **the effect of the fake ransomware simulator is fully
> rolled back.** Inputs: brief §8 (canaries, entropy/magic, pre-write backup, rollback, SMB share
> monitoring), the accepted VIRUSKOV items P-VK-1 (b), P-VK-2, P-VK-3, P-VK-7…P-VK-11 (D-71) and the
> maintainer's protection goals P-2, P-3 (user-mode part), P-5 (rules) and P-6 (D-100, D-101).
> Passive mode (D-41) stays the default; every action that stops, quarantines or restores is opt-in
> until the response policy of P-VK-1 is in place.

## 0a. Refresh (2026-11-30, against the code after Phase 6.5 and Phase 7 WP A/C; research `docs/RESEARCH.md` §6)

This plan is a draft until Phase 8 starts; it is read again immediately before WP 0 and updated
where it no longer fits. Findings so far:

- **What already exists.** `av-behavior` runs a real-time ETW session with
  `Microsoft-Windows-Kernel-File` (CREATE, WRITE, DELETE_PATH, RENAME_SETLINK_PATH,
  CREATE_NEW_FILE), a bounded FileObject→path map and counted drops; rules B-0002 (shadow-copy
  deletion) and B-0005 (rename burst to one new extension) and the simulators `rename-burst`,
  `shadow-list`, `shadow-delete-dryrun` exist. `av-quarantine` already provides the encrypted,
  integrity-checked store, DPAPI key wrapping and the hash-chained audit log; `av-device` reads the
  USN journal. `av-ransom` is an empty crate; there is no `SignalSource::Ransom`, no `av-cli guard`
  and no `ransom-sim`.
- **WP A builds on the existing sensor** instead of a second ETW session: the per-process/per-tree
  counters consume `av-behavior`'s normalized file events. File identity: FileKey within a session
  plus the stable NTFS file ID taken from a handle query at first sight or a USN join (ETW has no
  stable ID); a file that vanished before the query is counted, never ignored. New source
  `SignalSource::Ransom` with the same shape as `Behavior` (a single indicator capped below
  `Malicious`, two independent indicators can reach it, D-46); the cap goes into the policy with a
  test.
- **Ransom-note patterns** are our own; ThreatLabz `ransomware_notes` (MIT, licence text to be read
  first) is used only to derive and test them, never committed verbatim (notes can name victims).
  No third-party extension list is used (none with a verified permissive licence).
- **WP B (backup) timing.** ETW reports a write after the I/O started, so the earliest user-mode
  point is the create/open-for-write event (Kernel-File CREATE with write access) of an unknown
  process: the copy is taken then, and the race with the first write is measured and documented
  (the real pre-write hook stays Phase 10). The cache reuses `av-quarantine`'s format, key handling
  and audit log rather than a second crypto design; the overhead is measured with our own benchmark
  (no published user-mode figures; ShieldFS/Redemption are kernel designs).
- **WP C (response).** Suspension with `NtSuspendProcess` per process after re-checking PID +
  creation time; any failure to open a process, a protected/PPL level (`ProcessProtectionLevelInfo`),
  `IsProcessCritical`, the session-critical system processes and our own process are never
  touched. Network block through a WFP dynamic session (filters vanish with the session; the CLI
  holds it for the run, the Phase 9 service later). Job objects are not used for foreign processes.
- **WP 0.** Raw-disk writes are not visible in Kernel-File: the spike evaluates the DiskIo class /
  `Microsoft-Windows-Kernel-Disk` on the Windows runner before the rule is written. Vulnerable-driver
  rules use LOLDrivers data (Apache-2.0, attribution in THIRD_PARTY.md; Authentihash fields checked
  in `drivers.spec.json` at import); Microsoft's blocklist is a reference only, never embedded.
- **WP E.** Shadow copies are listed through WMI `Win32_ShadowCopy` via the `windows` crate (no new
  crate) and read through the GLOBALROOT device path with `SeBackupPrivilege`; creating a snapshot
  is opt-in (a system change). NTFS undelete: `ntfs` 0.4.0 (MIT OR Apache-2.0, read-only, no release
  since 2023) versus an own bounded MFT reader is decided at WP E start; either way a fuzz target,
  and TRIM/cluster-reuse limits are reported to the user, never hidden.
- **WP F.** Own byte-slice MBR/GPT parsers (small, fuzzable; `gpt`/`mbrman` read from devices),
  read-only raw disk access; the ESP is read without mounting it (mounting is a system change);
  Secure Boot state from the registry and `GetFirmwareEnvironmentVariableExW`, with the CI VM's
  missing variables handled as "unknown", not as an error.
- **System changes** (snapshots, WFP filters, restores, boot-record writes) stay opt-in and are
  exercised only on the CI runner or in a VM.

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

**Status of WP 0 and WP A–D (2026-11-30).** WP 0 is implemented (D-134, D-135; P-VK-3 (b)/(c)
stay open, D-136). WP A+B (detection, backup cache, journal; D-137..D-143) and WP C+D (response
policy, process response, WFP block, tree rollback, persistence baseline, the guard pipeline and
`av-cli guard run|rollback|persist`; D-144..D-149) are implemented. The phase acceptance is met on
Linux: `simulators/av-sim/tests/ransom_acceptance.rs` (detect → suspend + terminate → image copy
quarantined → byte-identical rollback, sentinel next to the test directory unchanged; also the
slow / Base64 / random-extension / application-data variant), `remediation_acceptance.rs`
(persistence points restored item by item, created and modified files rolled back) and
`crates/av-ransom/tests/negative_workloads.rs` (nine legitimate workloads, none `Malicious`). The
real ETW path (single process and two children, `remediation-sim --system`, the WFP session) is the
blocking Windows CI step "Ransomware guard acceptance (ETW)"; its first run is outstanding, so the
phase counts as done only after it is green. Deviations: the mapped-share / SMB cases are not
exercised (D-149, T-184); the backup is a baseline + capture on first sight, the race is measured
(D-142). WP E and WP F are delivered separately (D-150..D-159).

### WP E status (2026-11-30)

Implemented (D-150..D-153): `av_ransom::recovery` — `vss` (WMI `Win32_ShadowCopy` listing,
GLOBALROOT read with `SeBackupPrivilege`, create-new copy), `ntfs` + `undelete` (own bounded MFT
reader instead of the `ntfs` crate; states `resident` / `clusters_free` / `partly_reused` /
`unsupported`; extraction refused onto the examined volume), `family` (own indicator database
`rules/ransom/families.toml`, decryptor links to No More Ransom only, terms read 2026-11-30) and
`av-cli recover shadows | shadow-copy | undelete list|extract | identify`. Fuzz targets
`ntfs_mft`, `ransom_families`. Tests over synthetic NTFS images (`av_testkit::ntfs`); the Windows
part (shadow round trip, raw undelete on `C:`) is the blocking CI step "Recovery and boot-record
acceptance" and has not run yet. Deviation from §1: creating a snapshot is not offered by the CLI
at all (a system change for the Phase 9 service with its policy), only used by the CI test. After merging WP C+D, the shadow-copy listing
uses the shared read-only WMI helper `av_ransom::wmi` (D-148) instead of its own COM setup, and
the `windows` crate entry of `av-ransom` is the one of WP C+D (same features).

### WP F status (2026-11-30)

Implemented (D-154..D-159) as the new crate `av-boot`: own MBR/GPT/VBR parsers, read-only
device layer (images, `\\.\PhysicalDriveN` with `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`), bounded FAT
reader for the ESP (never mounted), HMAC-SHA256 baseline (`OAVBOOT1`, DPAPI/0600 key file),
structural checks and baseline diff with stable codes, image-only restore with geometry
refusal, Secure Boot / setup mode / dbx report; `av-cli boot baseline | check [--scan-esp] |
restore | secureboot`. Fuzz targets `boot_mbr_gpt`, `boot_baseline`, `boot_fat`. Deviations
from §1: no restore of a live physical disk and no automatic restore on raw-disk write
detection (D-157: Phase 9 service / recovery media, blocking in the Phase 10 proposal); ESP
files are kept as hashes, not copies. The Windows part runs in the blocking CI step "Recovery
and boot-record acceptance" (not run yet).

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
