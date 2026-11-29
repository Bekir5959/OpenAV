# Phase 3 Plan — User-mode real-time protection

> **Status (2026-11-28): implemented.** `av-rt` (pipeline), `av-device` (Windows sensors and
> parsers), `av-cli watch`. Acceptance test passes on Linux (inotify, EICAR detected in ~0.1 s,
> `crates/av-cli/tests/watch.rs`). The Windows sensors' unit tests pass on the Windows CI runner (update 2026-11-29). Deviations
> from the draft below: the cache key has no content hash (the pipeline never opens files; T-38
> is handled by invalidation, D-41); the CLI uses `ReadDirectoryChangesW`, the USN sensor is left
> to the elevated service; MotW is used for priority, not yet as a detection signal; USB
> heuristics (`usb_root_findings`) run on every volume arrival in `watch --devices` (findings `USB-AUTORUN-INF`, `USB-HIDDEN-FOLDER-DECOY`; Windows, unit-tested on the CI runner, no real device arrival in CI).

> Acceptance criterion (`docs/PROJECT_BRIEF.md` §8): a newly downloaded/copied EICAR is caught
> within seconds. Passive mode: detect and report (optional auto-quarantine only with explicit
> configuration). Constraint: Rust only.

## 1. Scope

| In | Out (later) |
|---|---|
| `av-rt` engine (platform-neutral): change events → debounce → priority queue → scan (reusing `av-scan::Engine`) → report/optional quarantine | Blocking before execution (minifilter, Phase 10) |
| Windows sensors: NTFS **USN change journal** (`FSCTL_QUERY/READ_USN_JOURNAL`, file reference numbers, `OpenFileById`), `ReadDirectoryChangesW` fallback for FAT/exFAT/ReFS/network shares | ETW-based process attribution (Phase 4) |
| **Mark-of-the-Web**: read `Zone.Identifier` (ZoneId, HostUrl, ReferrerUrl) as a signal and a scan-priority input; propagate a "tainted origin" flag for files written by archivers/browsers (T-21/T-22) | Writing MotW back (needs the service) |
| **Device arrival**: `CM_Register_Notification` for volumes; scan newly mounted removable drives and ISO/VHD (classify via `IOCTL_STORAGE_QUERY_PROPERTY` bus type); flag `autorun.inf` and the "hidden folder + same-name LNK" USB trick | BadUSB keystroke timing (needs `av-agent`, Phase 4) |
| Linux/dev sensor: `inotify`-based watcher so the pipeline is testable here | |
| `av-cli watch <dirs>` (foreground) | Windows service hosting (Phase 9) |

## 2. Design

- **Event pipeline:** sensor → `ChangeEvent { file_id, path_hint, reason, volume, origin }` →
  debounce per file id (scan on `USN_REASON_CLOSE` / close-after-write, coalesce bursts) →
  bounded priority queue (MotW-tagged, removable media and executable types first) → worker pool →
  `Engine::scan_bytes` via a **handle opened by file id** (no path re-resolution) → result sink
  (JSON Lines report, optional quarantine with expected SHA-256).
- **Never drop silently:** queue overflow or USN journal wrap (`UsnJournalID` change) → recorded
  status + rescan of the affected directory; counters exposed in the summary (brief §6).
- **Cache:** (volume, file id, USN, size, mtime, content SHA-256) → last verdict; invalidated when
  the journal id changes (THREAT_MODEL T-38).
- **Privileges:** USN needs admin/SYSTEM; the CLI checks and explains; `ReadDirectoryChangesW`
  works unprivileged on directories the user can read.
- **Budget/limits:** per-file `Budget` as in Phase 1; global rate limit so a flood of writes cannot
  starve the machine (T-37).

## 3. Threat-model questions (to be written into THREAT_MODEL.md)

Evasion: write-then-execute faster than the debounce; files on FAT USB / network shares (no USN);
journal wrap/deletion; renames across directories. Weaponization: event floods to exhaust CPU or
hide a file in the backlog. Failure: false positives on build directories, locked files, cloud
placeholders (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` must not trigger downloads). Blind spots:
SMB shares written by remote machines, other sessions' profiles, VM disks.

## 4. Tests

- Pipeline unit tests with a fake sensor (debounce, priority, overflow accounting, cache invalidation).
- Linux integration: `av-cli watch` on a temp dir; write EICAR → detection within 2 s; write
  EICAR inside a zip → detection; burst of 10 000 files → bounded memory, no silent drop.
- Windows (`#[cfg(windows)]`, type-checked here, executed once Windows CI/VM is available): USN
  reader against a temp volume directory, MotW parsing of real `Zone.Identifier` streams, device
  notification registration.
- Fuzz target for the `Zone.Identifier` parser (`motw_parse`) and the USN record parser
  (`usn_parse`).
