# Phase 1 Plan — CLI Scanner (v0.2 — Fable advisor review applied)

> **Status (2026-11-28): implemented.** EICAR matrix (`crates/av-scan/tests/eicar_matrix.rs`) passes on Linux for plain, zip, stored zip, 3-level nested zip, 7z, tar.gz, RAR5 (by path and spooled), padded/embedded EICAR, bombs and depth limits. Still open for acceptance: the System32 false-positive run and the Windows-only tests (ADS, WinVerifyTrust), which need a Windows VM; see `docs/audits/` for review findings.

## v0.2 changes (advisor findings)

- **M1** RAR: `unrar::read()` is unbounded → our own wrapper on top of `unrar_sys`, cancellable callback, dictionary ≤ 64 MiB, single Mutex (D-19, D-20).
- **M2** Budget in real bytes: `av_core::BudgetReader` / `read_bounded`; the budget is shared per top-level file; in 7z, `EntryDecision::Stop` on budget overrun.
- **M3** `yara_x::Scanner` is `!Send` → the engine holds `Arc<Rules>`, one `Scanner` per thread.
- **M4** `authenticode` 0.6 → `digest 0.10` (`sha2 0.10`), `PeTrait` via the `object` feature; on Linux a digest mismatch is +30, on Windows the verdict is `WinVerifyTrust`.
- **M5** `ScanStatus` is separate from the verdict (D-21).
- **M6** System32 FP definition (D-22); the timestamp was removed from the PE heuristics; TLS/.NET are `Info`; PE source cap 35; the certificate table does not count as overlay.
- Q3: the same ID is counted once, per-source caps, container verdict = the worst of its children.
- Q6: two EICAR rules — strict (offset 0, ≤128 bytes, followed only by whitespace/Ctrl-Z; Malicious 100) and embedded (`EICAR-EMBEDDED`, Suspicious; per T-12 it does not condemn the data container).
- Additions: scanning of archives embedded in a PE overlay/SFX; JSON Lines report (schema, engine/rule/hashDB version, limits, status, duration, object tree, summary); MD5/SHA-1 off by default; thread pool + bounded channel; Windows: `FILE_FLAG_OPEN_REPARSE_POINT`, skip cloud placeholders, WOW64, hardlink deduplication, `WTD_REVOKE_NONE|WTD_CACHE_ONLY_URL_RETRIEVAL`, `CERT_CHAIN_POLICY_MICROSOFT_ROOT`.
- Contracts frozen: the signatures of `av-core` (Signal, Budget, BudgetReader, ScanStatus, decide) and `av-scan::{filetype, archive, pe, names}`; shared test kit `av-testkit`.

---


> Acceptance criterion: EICAR is caught in every variant; no FPs in a System32 scan.
> Planned by the lead agent; the advisors are Fable agents (2026-11-28).

> **Note (2026-11-28):** §§1–5 below are the original v0.1 text, kept for history. Where they differ from the v0.2 changes above or from the code (`crates/av-core`, the frozen `crates/av-scan` signatures, `fuzz/`), the v0.2 list and the code win: e.g. scores are deduplicated by id and capped per source, operational limits are `ScanStatus` only (D-21), `walk` streams entries to a sink, fuzz targets are `archive_walk`/`filetype_detect`/`pe_analyze`/`names_check`, RAR uses `unrar_sys` directly (D-19).

## 1. Scope

| In | Out (later phases) |
|---|---|
| Hash DB (SHA-256), YARA-X, file type, archive extraction (zip, 7z, rar, tar, gz), PE analysis, Authenticode, name tricks, risk score, JSON report, CLI | worker process/AppContainer (in-process in P1, but the API can be moved into the worker), quarantine (P2), real-time (P3), ML (P7), UPX unpacker (P1.5 — a separate sub-phase), CAB/ISO/MSI/OneNote/CHM |

## 2. Design

### 2.1 `av-core`

```rust
pub enum Verdict { Clean, Suspicious, Malicious }        // Malicious instead of "Block": verdict ≠ action
pub enum Direction { Malicious, Suspicious, Benign, Info }
pub struct Signal {
    pub source: SignalSource,        // Hash, Yara, Pe, Archive, Name, Signature, Limits ...
    pub direction: Direction,
    pub confidence: Confidence,      // integer 0..=100 (no floats → deterministic)
    pub score: i32,                  // score contribution (negative for Benign)
    pub id: String,                  // e.g. "HASH-SHA256", "Y-0001", "PE-WX-SECTION"
    pub reason: String,              // human-readable reason (English per D-23)
    pub attack: Vec<String>,         // ATT&CK IDs
    pub path: Vec<String>,           // location inside the archive: ["a.zip", "b.7z", "eicar.com"]
}
pub struct Policy { suspicious_threshold: i32, malicious_threshold: i32, ... }
pub fn decide(signals: &[Signal], policy: &Policy) -> Decision  // Decision { verdict, score, reasons }
pub struct ScanLimits { max_file_size, max_total_unpacked, max_depth, max_entries,
                        max_ratio, max_entry_size, deadline }
```

Decision rules (deterministic, tested):
1. Any `Malicious` signal with `confidence >= 90` → `Malicious` (hash match, high-confidence YARA).
2. Otherwise `score = Σ score` (Benign is negative, but **Benign signals can lower the total score by at most −30**; a "signed" tag cannot pull a file to clean without limit).
3. `score >= malicious_threshold (100)` → Malicious, `>= suspicious_threshold (40)` → Suspicious.
4. "Unscanned" (budget overrun, password-protected archive, parser error) → a `Suspicious` contribution (+20), never a guarantee of `Clean`.

### 2.2 `av-scan`

- `hashdb`: text format `sha256hex  name` (lines starting with `#` are comments), `HashSet<[u8;32]>`. MD5/SHA-1 only in the report.
- `filetype`: our own magic detection (PE/MZ, ELF, ZIP+OOXML/JAR/APK subtype, 7z, RAR4/5, GZIP, TAR, CAB, CFB/OLE, PDF, LNK, ISO, RTF, script heuristics: PS1/JS/VBS/BAT/HTA). An extension/content mismatch produces a signal. Small, self-contained and fuzzable.
- `archive`: `trait Container { fn entries(&mut self, budget: &mut Budget, f: &mut dyn FnMut(EntryMeta, &[u8]) -> Flow) }`
  - zip (`zip`), 7z (`sevenz-rust2`), tar (`tar`), gzip (`flate2`), rar (`unrar` — C++).
  - Every entry is extracted **into memory**, not written to disk (D-03). Because unrar wants a file path: RAR → not into a temporary directory; if `unrar` has no memory/stream API the processor is forced to use a temporary file → **open question (for the advisor)**.
  - `Budget`: total unpacked bytes, entry count, depth, ratio (unpacked/compressed), single entry size, time. Overrun → `ARCHIVE-LIMIT` signal (Suspicious, +20) and scanning of that branch stops.
  - Password-protected/encrypted → `ARCHIVE-ENCRYPTED` (+25; a common technique in e-mail attachments). *Superseded by D-33/D-43: alone it stays below Suspicious, but the result is never complete.*
  - Entry names are for the report only; `..`, absolute paths, ADS and device names produce a signal.
- `yara`: `rules/yara/*.yar` is compiled (`yara_x::Compiler`), `Scanner::set_timeout`. Rule `meta.confidence` → Signal confidence. Default package: `eicar.yar` (+ community rules later, with a license check).
- `pe`: goblin + our own robustness checks. Signals: W+X section, entry point in the last section / in a writable section / outside any section, high-entropy section (>7.2), known packer section names (UPX0/1, .aspack, .MPRESS…), very few imports (<5) + high entropy, overlay size/entropy, fake/future timestamp, TLS callback, .NET. Parse error → `PE-MALFORMED` (+15). goblin calls are wrapped in `catch_unwind`.
- `names`: RTLO (U+202E) and other bidi control characters, double extension (`invoice.pdf.exe`), extension with spaces, system process name in the wrong directory (`svchost.exe` outside System32), homoglyph/lookalike name (`svch0st.exe` — Levenshtein ≤1 + a digit/letter confusion list).
- `engine::Engine`: `scan_file(path)`, `scan_bytes(name, &[u8], ctx)`; recursive; collects the signals of every layer; `av_core::decide`. The Engine is `Send + Sync`, rules are compiled once.

### 2.3 `av-sig`

- Platform-independent: is there a PE certificate table; **compute the Authenticode digest and compare it with the digest in the signature** using the `authenticode` crate → a mismatch = `SIG-HASH-MISMATCH` (SigThief/modified file, +60). Signer CN/serial/issuer metadata goes into the report.
- Windows: `WinVerifyTrust` (WINTRUST_ACTION_GENERIC_VERIFY_V2, revocation offline/cached) + if unsigned, catalog signature via `CryptCATAdminAcquireContext2` / `CalcHashFromFileHandle2` / `EnumCatalogFromHash`. Result: `Signed{signer, catalog: bool}` / `Unsigned` / `Invalid(reason)`. A valid Microsoft signature/catalog → `Benign` (−30, capped). This is the main basis for the System32 FP criterion.
- No network: revocation checking with `WTD_CACHE_ONLY_URL_RETRIEVAL` (scanning must not wait on the network).

### 2.4 `av-cli`

```
av-cli scan <path>... [--json] [--rules DIR] [--hashdb FILE] [--max-depth N] [--max-size MB] [--follow-symlinks=false]
av-cli rules check DIR
av-cli version
```
- Directory walk with `walkdir`; symbolic links/junctions are **not followed** (default).
- On Windows, ADS scanning (`FindFirstStreamW`) and long path (`\\?\`) support.
- Exit code: 0 clean, 1 suspicious found, 2 malicious found, 3 error.
- The JSON report schema is versioned (`"schema": 1`); per file: path, size, hashes, type, verdict, score, signals, duration, errors.

## 3. Test plan

- EICAR is **generated at runtime** (the string is split into two parts in the repository and joined; to avoid Defender/GitHub scanning).
- Variants (automated tests, Linux): plain, zip, zip-in-zip (3 levels), 7z, tar.gz, rar (we cannot produce RARs for the tests → **open question**: there is no rar binary; can a RAR fixture be committed to the repository as a small file we produced ourselves?), password-protected zip (cannot be caught → `ARCHIVE-ENCRYPTED`; per D-33/D-43 Clean + incomplete, exit 3), Unicode name, RTLO name, long path, EICAR with junk appended/prepended (the EICAR standard's 128-byte limit — decide whether our YARA rule also catches the extended variant).
- Windows-only tests (`#[cfg(windows)]`): EICAR inside an ADS, catalog-signed `notepad.exe` → Benign, WinVerifyTrust.
- Zip bomb: a generator test for a 42.zip-like nested bomb + a single high-ratio entry → budget overrun signal, the memory ceiling is not exceeded.
- Unit tests: `decide` table tests, filetype, names, hashdb parsing, budget.
- Fuzz: `filetype`, `pe`, `archive_zip`, `archive_7z` targets under `fuzz/` (Linux, nightly — there is no nightly in the container → left to CI, or permission is requested).
- System32 FP: in the CI Windows job, `av-cli scan C:\Windows\System32 --json` → assert a Malicious count of 0; the Suspicious list as a report artifact. (CI is currently not running → open risk.)

## 4. Implementation order and parallelism

1. Lead: `av-core` types + `decide` + `ScanLimits/Budget` (interface contract) — this first, then the parallel work.
2. Parallel (Fable agents, in separate worktrees):
   - A: `av-scan::archive` (zip/7z/tar/gz/rar + Budget + bomb tests)
   - B: `av-scan::pe` + `filetype` + `names`
   - C: `av-sig` (platform-independent part + Windows part; the build check on Windows is left to CI)
3. Lead: `hashdb`, `yara`, `engine`, `av-cli`, EICAR tests, integration, review.
4. Fable review (code review, findings are fixed), docs (COVERAGE/THREAT_MODEL update), commit.

## 5. Open questions (for the advisor)

1. The `unrar` crate may only open from a file path → is it possible to extract a RAR into memory? If not, what should the temporary file policy be (conflict with D-03's "nothing is written to disk" rule)?
2. How do we produce a RAR test fixture (the rar binary is licensed/unavailable)?
3. Is an integer score + threshold enough for signal combination, or should it be a log-odds-like model?
4. Are `catch_unwind` + a size limit enough against goblin's panic/excessive memory risk, or is a worker process mandatory in P1?
5. Are the yara-x build time/binary size a problem for the CLI? Should the `pulley` feature be the default?
6. EICAR's 128-byte limit and the "trailing whitespace/junk" variant: should we stay faithful to the official definition?
