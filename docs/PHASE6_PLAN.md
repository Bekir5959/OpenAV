# Phase 6 Plan — Memory scanner

> Acceptance criterion (`docs/PROJECT_BRIEF.md` §8): **a test payload decrypted in memory is caught
> by YARA.** Passive: the scanner only reads and reports; it never writes to, suspends or
> terminates a scanned process. Decision record: D-51.

## 1. Scope

| In | Out (later) |
|---|---|
| `av-memscan` (lib): bounded region enumeration, chunked reads with overlap, YARA matching of every scannable region, memory heuristics, image-vs-disk check of the main image's code section | All loaded modules (DLL stomping beyond the main image), IAT/EAT hook analysis, thread start addresses |
| Windows backend (`VirtualQueryEx`/`ReadProcessMemory`, `PROCESS_QUERY_LIMITED_INFORMATION \| PROCESS_VM_READ`) and a Linux development backend (`/proc/<pid>/maps` + `/proc/<pid>/mem`, own process and direct children only) | Triggered scans from behaviour alerts / AMSI (Phase 9 service), periodic sweeps |
| `av-cli memscan --pid N \| --all [--format human\|jsonl]` | Dumping or quarantining memory (never: reports hold offsets and rule ids only) |
| `av-sim mem-decrypt` simulator and the acceptance test (Linux: normal test; Windows CI: blocking step) | Kernel memory, protected (PPL) processes, ETW-TI based injection telemetry |
| Fuzz target `memscan_parse` (PE headers/relocations, code check, maps lines) | |

## 2. Design

- **Layering.** The core (`region`, `plan`, `pe`, `maps`, `scan`, `report`) is platform-neutral
  and unit-tested on Linux. A `MemorySource` trait (`regions`, `read`, `image_path`) abstracts the
  backends; the content engine is a `Matcher` (av-cli and the tests pass
  `av_scan::yara::YaraScanner::scan`), so `av-memscan` does not depend on `av-scan` and stays
  type-checkable for the Windows target on Linux.
- **Regions.** Committed regions only; guard pages, no-access regions and special kernel mappings
  (`[vvar]`, `[vsyscall]`) are *unscannable by design* (counted, not an error). Execute-only pages
  are read. Budgets via `av_core::Budget`: 50,000 regions, 64 MiB per region (prefix, reported
  partial), 1 GiB and 60 s per process, 5 s matcher timeout per chunk.
- **Chunks.** 1 MiB reads with 4 KiB overlap (step = chunk − overlap): any rule string up to
  4 KiB that crosses a chunk border lies wholly inside one chunk (exhaustively tested). Hits are
  de-duplicated per region and carry the region range as their path (`mem:0x…-0x…`).
- **Partial reads.** `ERROR_PARTIAL_COPY`/`EIO` and read failures are scanned as far as read and
  reported on the region and the process status (never silent). The scan buffer is zeroed after
  use.
- **Heuristics** (source `Memory`, policy cap 35 < `Suspicious` threshold 40):
  `MEM-PRIVATE-EXEC` (10, private executable memory), `MEM-EXEC-UNBACKED` (10, executable
  non-image mapping, e.g. `memfd:`), `MEM-RWX` (15), `MEM-CODE-MODIFIED` (25, main image's code
  section differs from its file outside relocated bytes), `MEM-IMAGE-MISMATCH` (25, in-memory
  headers do not describe the file). Only YARA hits (decisive source) can convict; JIT engines
  legitimately own private executable and RWX memory.
- **Image check** (idea in the spirit of pe-sieve; no code taken): find the non-DLL image mapping
  whose headers match the file from `QueryFullProcessImageNameW`, parse both headers with a
  bounded parser, mask every byte the base relocation table patches, compare up to 32 MiB of the
  code section. Unreadable or partial code is `Failed`, never "unmodified".
- **Process access.** `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` first and
  `GetProcessInformation(ProcessProtectionLevelInfo)`: protected processes are *skipped* with a
  reason; then the handle with `| PROCESS_VM_READ` only. Access denied and exited processes are
  skipped; the scanner's own process is skipped (it holds the compiled rules).
- **Exit codes** like `scan`: 2 malicious, 1 suspicious, 3 if any process or region was skipped,
  partial or failed and nothing worse was found (also when nothing was scanned), 0 otherwise.

## 3. Threat-model questions (rows T-92…T-98)

| Question | Answer |
|---|---|
| Bypass | Payloads encrypted at rest between uses (sleep obfuscation), module stomping inside DLLs other than the main image, guard pages / `PAGE_NOACCESS` toggling, freeing before the scan (race), rule strings longer than the overlap across chunk or adjacent-region borders (shorter ones are found by the overlap and the region seam scan, T-97), regions beyond the budgets (reported `partial`). Closed by the audit fixes (D-53): strings split across adjacent regions; hollowed main images with wiped, forged, DLL-flagged or no-access headers (the base comes from the PEB and the kernel's mapped-file record, T-98); patches inside relocated pointer slots and files that declare relocations over all code (relocations are recomputed, abnormal density is flagged); code in executable sections other than `.text` and code beyond the comparison cap (incomplete, never unmodified); early ends of the region enumeration (partial) |
| Weaponize | A scanner that reads every process can leak secrets: reports carry addresses, sizes, protections and rule ids only, never bytes; the handle has no write/operation rights; the read buffer is zeroed |
| Failure | Protected processes, huge processes (budgets, partial status), YARA timeouts, processes exiting mid-scan, region enumeration ending early, a truncated process list, an image check that fails or is cut short — all reported, exit code 3 |
| Blind spot | Kernel memory, PPL processes, memory that is never resident while we scan, other security products whose memory holds signatures (false positives possible; documented) |

## 4. Tests and acceptance

- Unit (Linux): protection/type decoding, heuristics, chunk-plan coverage (exhaustive), PE parser
  and relocation masking with a synthetic image, the scan loop over a fake process (cross-border
  hit, partial read, every budget, matcher timeout, patched image), maps parser, report exit codes,
  dev backend reading its own memory.
- Windows unit tests (CI): process listing, refusing self, enumerating and reading a child
  `cmd.exe`.
- **Acceptance** `simulators/av-sim/tests/memscan_acceptance.rs`: start `av-sim mem-decrypt`,
  scan before decryption (no YARA hit), let it decrypt, scan again: exactly `EICAR_EMBEDDED` in the
  private regions holding the RW and RX pages, `MEM-PRIVATE-EXEC` on the RX page, verdict at least
  Suspicious; then the simulator wipes and frees the pages. Linux: normal test (dev backend).
  Windows: `#[ignore]`d, run by the blocking "Memory scanner acceptance" CI step.
- Fuzz: `memscan_parse`.
