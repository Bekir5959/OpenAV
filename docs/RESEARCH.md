# OpenAV — Technology Research and Decisions (2026-11-28)

> Compiled from crates.io/docs.rs/GitHub and primary sources. `[?]` = unverified, confirm before use.

## 1. Crate decisions

| Area | Choice (version) | Alternative / note | Rationale |
|---|---|---|---|
| YARA | `yara-x` 1.25.0 (BSD-3) | `boreal` 1.4.0 (built-in process scanning) | Official, active. The `magic` module needs libmagic → disabled. No process scanning API; we read memory ourselves. A serialized rule blob is not considered trusted input → signed. Heavy build because of Wasmtime. |
| PE | `goblin` 0.10.7 + `object` 0.41 | `pelite` (stale), `exe` (GPL-3 ✗) | goblin is strict and has a history of panics/excessive memory on bad PEs → worker + `catch_unwind` + fuzzing. Overlay computation and Rich header [?] are our own. For EMBER parity we will need our own pefile-style tolerant parser. |
| Authenticode | `windows` (WinVerifyTrust, CryptCATAdmin*) + `authenticode` 0.6.0 | `picky` (RC for years) | The final verdict is the OS API; pure Rust is for metadata only. |
| Win32 | `windows` 0.62.2 / `windows-sys` 0.61.2 | — | ⚠ No release on crates.io since October 2025, repository tags have changed [?] → check in Phase 0. |
| ETW | `ferrisetw` 1.2.0 (vendored/fork) | a thin consumer with `windows-sys`; `one_collect` (MS) | Last release June 2024, semi-maintained. System-logger mode support [?]. |
| ML training | `perpetual` 2.5.0 (primary; adopted in Phase 7 WP B, D-125 — see the note below the table), `forust-ml` 0.8.1 (cross-check, dropped in the Phase 7 refresh) | `lightgbm3` (C++ FFI) — a candidate as a training-only side component (memory-efficient u8 binning) | Pure Rust, monotonic constraints, early stopping, missing values, serde. No large-scale benchmark [?]; f64 input → memory. The version must be pinned (the 3.0.0-rc history is odd). |
| ML inference | Our own flat-array tree evaluator | `tract-onnx`, `bosk`, `ort` ✗ | ~200 lines, dependency-free, fuzzable; ort is a perpetual RC + C++ DLL. |
| Signature/hash | `ed25519-dalek` 3.0.0 (`verify_strict`), `sha2` 0.11.2, `blake3` 1.8.8 | `tough` 0.24 (TUF) | Initially our own minimal scheme (monotonic version + expiry + freeze protection); TUF to be evaluated later. |
| Archives | `zip` 9.9, `sevenz-rust2` 0.27, `lzma-rust2` 0.26, `flate2` 1.1 (miniz_oxide), `tar` 0.4, `cab` 0.6, `cfb` 0.16, `msi` 0.11, `lnk` 0.6, `hadris-iso` | RAR: `unrar` (C++, approved); CHM: no pure Rust | None of them is assumed to be fuzz-hardened. `unrar` only inside the worker, with extraction budgets (see DECISIONS). CHM in v1 is "unscanned → suspicious". `onenote_parser` MPL-2.0 was accepted. |
| File type | `file-format` 0.29 | `infer` 0.22 | Has CFB/ZIP subtypes (Office, MSI, VHDX). Our own detectors for scripts/polyglots. |
| UPX | Our own clean-room unpacker (NRV2B/D/E + LZMA + filters) | — | No crate exists; UPX is GPL → no code is copied. ~1–2k lines. |
| Service | `windows-service` 0.8.1 | — | Mature (Mullvad). |
| IPC | `tokio` named pipes (`create_with_security_attributes_raw`, `reject_remote_clients`, `first_pipe_instance`) | `interprocess` 2.4 | SDDL + client PID/signature verification. |
| AppContainer | Our own `av-sandbox` crate | `rappct` 0.13 (young) | Critical security code, few dependencies. |
| USN | Our own code (`windows-sys`) | `usn-journal-rs` 0.4, `ntfs-reader` 0.4.5 | Studied as references. |
| AMSI | `windows` `#[implement]` | example: radkum/amsi-rs | AMSI signature checking is off by default (FeatureBits). |
| Driver | `wdk`/`wdk-sys` 0.5 + our own bindgen for `fltKernel.h` | `fsfilter-rs` (stale) | windows-drivers-rs has **no filter manager bindings**. High risk, Phase 10 / test VM only. |
| UI | Tauri 2.12 (tray-icon) | Tauri 3 alpha ✗ | The UI runs with user privileges; the WebView is never in SYSTEM. |
| Supply chain | `cargo-deny` 0.22, `cargo-audit` 0.23, `cargo-vet` 0.10, `cargo-auditable` 0.7, `cargo-fuzz` 0.13, `cargo-xwin` 0.24 | — | cargo-fuzz is fragile on Windows → fuzzing in Linux CI. |

**perpetual 2.5.0 in practice (Phase 7 WP B, D-125).** Every release since 1.9 declares
`#![feature(array_ptr_get)]` (unused) and pins nightly upstream, so stable rustc rejects it
(E0554); `RUSTC_BOOTSTRAP=perpetual` (crate-scoped) builds it on stable 1.97/1.95. Its trees are
public (`Tree::nodes` with `split_value: f64`, `weight_value: f32`, `missing_node`), so they export
exactly; prediction is `base_score` + Σ `weight_value as f64` with `x < split_value` → left, NaN →
missing branch. Input is a dense column-major `f64` matrix only (the plan's u8 binning would have
needed a custom data path). With fewer than 10^(−budget)·1000 rows per column it samples columns
per tree (budget 0.5: below 316 rows per column, minimum 40 columns), and boosting stops as soon
as one tree cannot split — on small or wide data it stops after a few trees (seen on synthetic
data with 1,500 rows × 2,568 columns). Trees grow leaf-wise up to a node allocation computed from
the memory limit (≤ 10,000), giving deep trees (depth 57 at 125 nodes). It also stops when the
training loss does not improve for 3 rounds. Training is deterministic for fixed rows, seed and
thread count only while the memory limit binds: the arena is also capped by the free memory
`sysinfo` reports at start, so a run on a busier machine may allow fewer nodes per tree.

## 2. Platform realities

| Topic | Feasibility for a hobby project | Note |
|---|---|---|
| USN journal | High | Notification only, cannot block; no PID; not available on FAT/exFAT/SMB → `ReadDirectoryChangesW`. |
| MotW | High | Read the ADS directly; 7-Zip does not propagate it by default; inside ISOs it propagates since the 2022 patch; VHD [?] → a mounted virtual disk is treated as untrusted. |
| Device arrival | High | `CM_Register_Notification`; ISO/VHD = `BusTypeVirtual/FileBackedVirtual`. No Raw Input in session 0 → session agent. |
| ETW | Medium-High | **No** Threat-Intelligence provider (PPL+ELAM+MVI). System provider GUIDs on Win11; EvtSubscribe for the Security log. |
| WESP (November 2026) | Unknown | User-mode blocking APIs; appear to be open only to MVI partners for now [?]. |
| AMSI provider | High | Loaded into every host process → minimal, panic-safe. |
| Memory scanning | Medium | PPL processes cannot be read; JIT FPs are heavy. |
| AppContainer worker | High | Launching from SYSTEM is somewhat fiddly. |
| Safe file operations | Medium (error-prone) | `OBJ_DONT_REPARSE`, POSIX delete, Redirection Guard; Defender had repeated vulnerabilities in this class between 2020 and 2026. |
| Self-protection (driverless) | Low | Service DACL, service SID, watchdog, tamper evidence. Admin always wins. |
| Driver signing | Low (production) / High (lab) | EV + Partner Center; cross-sign trust was removed in April 2026. testsigning = VM with Secure Boot off. |
| Developing from Linux | Build: Medium-High / Test: Low | cargo-xwin builds; Windows tests on `windows-latest` + the local VM. |

## 3. EMBER2024 summary

- 3.23M files (2.626M train / 606k test), September 2023–December 2024, weekly temporal split; Win32/Win64/.NET/APK/PDF/ELF. No binaries, only raw feature JSONL + labels (family, tags from ClarAVy).
- Feature v3 = 2568 dimensions. Challenge set: 6,315 evasive malware samples.
- License Apache-2.0; HF `joyce8/EMBER2024`. Can be read line by line from Rust with `serde_json`.
- Parity pitfalls: sklearn FeatureHasher (MurmurHash3 x86_32, seed 0, signed/unsigned groups), float32 arithmetic in ByteEntropy, upstream bugs in the string regexes (must be copied exactly), pefile's tolerance vs goblin's strictness.
- Published reference: ROC AUC ≈ 0.995, ≈ 94.5% TPR at 1% FPR [?].
- Findings while reproducing thrember (Phase 7 WP A, 2026-11-30; details `docs/PHASE7_FEATURES.md`):
  thrember (commit `0ef753e`) needs signify < 0.8 (0.8 removed `iter_signed_datas`, so every PE
  fails) and oscrypto newer than 1.3.0 on OpenSSL ≥ 3.0.10; its package `__init__` imports
  lightgbm/polars, `features.py` alone does not. EMBER2024 mixes NumPy versions: ~27 % of the
  challenge lines have a float32 string entropy (NumPy 1.x value-based casting), the rest float64
  (NumPy 2). NumPy's AVX-512 build uses SVML `log2`, which differs from glibc in the last bit for
  ~14 % of random float32 inputs; the `libm` crate's `log`/`log2f` differ from glibc for ~7 % of
  inputs, so glibc's algorithms (ARM optimized-routines) were ported with glibc's FMA contractions
  (bit-exact on 10^7 inputs each). Upstream quirks kept for parity: the export count column is
  always 128, the last data directory is skipped, `email_addr` uses the MAC-address regex, the
  `base64string` regex has an unescaped `+`. All 6,315 challenge lines vectorize bit-exactly.
- Findings while training (Phase 7 WP B, 2026-11-30; D-126, `docs/ML_REPORT.md`): the per-type
  archives list every sample twice (lines *i* and *i* + n/2 of each weekly file; in the test
  archives 13 samples appear more often); the copies differ only in the capa-derived `caps`, `mbc`
  and `ttps` fields, so the vector is identical. Distinct samples: Win32 1,560,000 train
  (15,000 benign + 15,000 malicious per week, 52 weeks) and 359,994 test (12 weeks); Win64
  520,000 train (5,000 + 5,000 per week) and 119,993 test — the 2.08 M training samples of the
  plan, not the 4.16 M lines. Every line has a 0/1 label. The challenge set has no repeats
  (4,039 of its 6,315 lines are Win32/Win64).

## 4. Adversarial robustness

- Static GBDT models can be evaded at a 90%+ rate with functionality-preserving modifications (arXiv 2605.25937).
- Monotonic classification (Incer et al. 2018; used alongside the main model in Defender): padding cannot lower the score, at the cost of a lower detection rate.
- Decision: main model + monotonic second model + augmentation; ML is a single vote.

## 5. Addendum (HydraDragon) — crate and data research (2026-11-28)

> Source: review of the HydraDragonAntivirus project (2026-11-28). **Proposal — awaiting approval;** nothing below changes accepted decisions or the phase order. Details: `docs/PLAN_ADDENDUM_HYDRADRAGON.md`. Verified on crates.io/GitHub by research agents on 2026-11-28; anything not verified carries **[?]**.

| Need | Candidate | Licence | Status / note |
|---|---|---|---|
| Probabilistic set (hash/URL lists) | `xorf` 0.13.0 | MIT | Active; BinaryFuse16 ≈ 2.26 B/entry at 1/65 536 FP |
| Bloom filter (alternative) | `fastbloom` 0.17.0 | MIT/Apache | Active |
| Memory-mapped DB | `memmap2` 0.9.12 | MIT/Apache | Already in the tree |
| Multi-pattern literals | `aho-corasick` 1.1.5; `daachorse` 5.1.0 | Unlicense/MIT; MIT/Apache | Both already in the tree (yara-x) |
| Fuzzy hash | `tlsh2` 1.1.0 | Apache-2.0 OR BSD-3 | Pure Rust. **ssdeep crates (`ssdeep`, `ffuzzy`) are GPL → rejected** |
| Perceptual hash | `image_hasher` 3.1.1 (+ `image` 0.25.10) | MIT/Apache | Prefer a hand-written 32×32 DCT to avoid a large image-parser surface |
| Disassembler | `iced-x86` 1.22.0 | MIT | Active, `no_std` capable |
| Emulator (default) | `libmwemu` 1.0.2 (2026-11-14) | Apache-2.0 | Pure Rust, PE32/PE32+ loader, Windows API emulation, MSRV 1.95; some API families partial upstream |
| Emulator (optional helper) | `unicorn-engine` 2.1.5 | **GPL-2.0** | Separate GPLv2 helper process only (option "A", decided 2026-11-28); never in the product workspace. Past CVEs: 2021-44078, 2022-29692 + 2025–2026 heap overflows → sandboxed, one process per sample |
| Emulator (other) | `icicle-emu` | MIT/Apache | git-only, not on crates.io → conflicts with `allow-git = []` |
| JS parser | `boa_parser` 0.22.0 | Unlicense OR MIT | MSRV 1.91 → fits. `oxc_parser` 0.160 needs Rust 1.98 (would need an exact pin ≤ 0.151) |
| PowerShell parser | `tree-sitter-powershell` | MIT | C core → not proposed; hand-written tokenizer instead |
| TLS ClientHello | `tls-parser` 0.12.2 | MIT/Apache | Compute JA3 in-house; JA4+ (beyond JA4 client) is under the FoxIO licence → avoid |
| CIDR / domains | `ipnet` 2.12.2, `prefix-trie` 0.10.2, `psl` 2.1.266 | MIT/Apache | PSL data is MPL-2.0 (allowed); `psl` is already in the tree via `yara-x`, so the MPL-2.0 data is compiled into `av-cli` today (THIRD_PARTY.md §2) |
| String/URL sets | `fst` | MIT/Unlicense | For sorted string sets, not random hashes |
| Label noise | — | — | No Rust crate; implement confident learning (Northcutt et al. 2021) clean-room; cleanlab licence [?] |

**GPL boundary research (Unicorn).** GPLv3 does not solve the problem (GPLv3 is incompatible with
Unicorn's GPL-2.0-only licence and with the UnRAR licence). GPLv2 for the whole project is
incompatible with the Apache-2.0-only crates already in the tree (`sevenz-rust2`, `lzma-rust2`,
`flagset`) and with UnRAR. The FSF GPL FAQ (MereAggregation, GPLPlugins) treats fork/exec + pipes
with a domain-level protocol as separate programs; wasmtime/cranelift's LLVM exception makes them
GPLv2-compatible, which is irrelevant if the helper is separate. Not legal advice.

**Data sources.** abuse.ch SSLBL: CC0, but the JA3 list was last updated 2021-08-03 (weak signal).
URLhaus / MalwareBazaar: usage terms restrict redistribution → fetch locally, do not ship [?].
Tranco: no explicit licence, inputs include CC BY-NC / BY-SA lists → do not redistribute; build our
own allow list.

## 6. Phase 8 research (ransomware protection, recovery, boot records; 2026-11-30)

Web sources fetched 2026-11-30; items marked [?] are unverified and are checked again when the work
package that needs them starts.

| Topic | Finding | Source |
|---|---|---|
| Per-process file activity | `Microsoft-Windows-Kernel-File` (already subscribed by `av-behavior`: CREATE, WRITE, DELETE_PATH, RENAME_SETLINK_PATH, CREATE_NEW_FILE) carries the PID in every event header; files are identified by FileObject/FileKey (kernel pointers, not stable IDs) with the path only on create/rename/delete events — `av-behavior` already keeps the bounded object→path map. A stable NTFS file ID needs a handle query at first sight (races with deletion) or a join with the USN journal (file reference numbers, no PID). Events arrive **after** the I/O started: a true pre-write hook needs the Phase 10 minifilter. Loss is reported (`EventsLost`, `RealTimeBuffersLost`) and already counted. Raw-disk writes are not in Kernel-File (candidates: DiskIo class / `Microsoft-Windows-Kernel-Disk`, spike needed [?]). | learn.microsoft.com/windows/win32/etw/about-event-tracing; …/nt-kernel-logger-constants |
| Volume Shadow Copy | Listing: WMI `Win32_ShadowCopy` (DeviceObject `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`, InstallDate, ClientAccessible) through the `windows` crate's COM/WMI bindings; `IVssBackupComponents` only for creating snapshots. Reading: `CreateFileW` on the GLOBALROOT path with `SeBackupPrivilege` + `FILE_FLAG_BACKUP_SEMANTICS` (admin/Backup Operators). No shadow copies is the normal case (non-system volumes, `vssadmin delete shadows`). Creating a snapshot is a system change → opt-in. | learn.microsoft.com/windows/win32/vss/volume-shadow-copy-service-portal |
| NTFS undelete | `ntfs` 0.4.0 (Colin Finck, MIT OR Apache-2.0, read-only, `no_std`+alloc, `Read + Seek`, last release 2023-06): resident/non-resident attributes, attribute lists, sparse files; no compression/encryption; deleted-record recovery not documented (iterate MFT records with the in-use flag cleared, read `$DATA` runs, check `$Bitmap` that clusters are still free [?]). Limits: cluster reuse, TRIM on SSDs [?], in-place overwrite is never recoverable — only originals deleted after an encrypted copy was written. | github.com/ColinFinck/ntfs; crates.io/crates/ntfs |
| MBR / GPT | `gpt` 4.1.0 (MIT) and `mbrman` 0.7.0 (MIT OR Apache-2.0) read from `Read + Seek` devices, not byte slices [?]. The MBR (512 B) and GPT header (92 B) + entries are small → own byte-slice parsers (fuzzable). Raw read-only access `\\.\PhysicalDriveN`, sector size from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, layout from `IOCTL_DISK_GET_DRIVE_LAYOUT_EX`. ESP = GPT type C12A7328-F81F-11D2-BA4B-00A0C93EC93B; reading it without mounting needs a FAT reader (`fatfs`, MIT [?]); mounting is a system change. | crates.io/crates/gpt; crates.io/crates/mbrman |
| Secure Boot | `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled`; `GetFirmwareType`; `GetFirmwareEnvironmentVariableExW` (`dbx` under {d719b2cb-3d3a-4596-a3bc-dad00e67656f}, `SecureBoot`/`SetupMode` under {8be4df61-93ca-11d2-aa0d-00e098032b8c}) with `SeSystemEnvironmentPrivilege`; returns `EFI_SIGNATURE_LIST` blobs. CI VMs may lack the variables (`ERROR_INVALID_FUNCTION`). | learn.microsoft.com/…/nf-winbase-getfirmwareenvironmentvariableexw |
| LOLDrivers | magicsword-io/LOLDrivers, Apache-2.0 (repository level; no separate data licence stated); feeds `loldrivers.io/api/drivers.json` / `drivers.csv`, schema `drivers.spec.json`; ~700 drivers / ~2,400 samples (README and badges disagree). Per-sample hashes; Authentihash field names to be confirmed in the schema [?]. Attribution in THIRD_PARTY.md. | loldrivers.io/api; github.com/magicsword-io/LOLDrivers |
| Microsoft vulnerable driver blocklist | App Control policy (XML + `SiPolicy.p7b`), no redistribution grant → reference/comparison only, never embedded (consistent with D-71). | learn.microsoft.com/…/microsoft-recommended-driver-block-rules |
| Ransom notes | ThreatLabz `ransomware_notes` (MIT [licence text not yet read]): note texts of 100+ families, no extension list. Use for deriving and testing our own note patterns after review (notes can name victims → no verbatim fixtures). No permissively licensed extension list verified. | github.com/threatlabz/ransomware_notes |
| Response actions | Suspend: `NtSuspendProcess`/`NtResumeProcess` (ntdll, undocumented but stable, `PROCESS_SUSPEND_RESUME`), PID re-checked against the creation time; job objects only terminate and fail on processes already in a job [?]. Protection: `ProcessProtectionLevelInfo`, `IsProcessCritical`, any open failure = do not touch, plus a name/PID deny list. Network: WFP dynamic session (`FWPM_SESSION_FLAG_DYNAMIC`, filters vanish with the session), `ALE_AUTH_CONNECT_V4/V6` + `ALE_AUTH_RECV_ACCEPT`, condition `FWPM_CONDITION_ALE_APP_ID` (`FwpmGetAppIdFromFileName0`), admin. | learn.microsoft.com/…/nf-processthreadsapi-getprocessinformation; …/isprocesscritical; …/fwp/windows-filtering-platform-start-page |
| Rollback prior art | ShieldFS (ACSAC 2016, minifilter, copy-on-write after detection; ≥25 % I/O overhead in some cases) and Redemption (RAID 2017, write redirection, 2.6 % average) both intercept before the write in the kernel; UNVEIL is an analysis sandbox. No measured user-mode scheme found → copy on first observed open-for-write / write, plus canaries and VSS as a coarse net, measured by our own benchmark. | re.public.polimi.it/…/continella-shieldfs-2016.pdf; khoury.northeastern.edu/…/raid2017redemption.pdf |

## 7. Phase 10 research (minifilter driver; 2026-11-30)

| Topic | Finding | Source |
|---|---|---|
| windows-drivers-rs | Crates `wdk-build` 0.6.0, `wdk-sys` 0.5.2, `wdk` 0.5.0, `wdk-alloc` 0.4.2, `wdk-panic` 0.5.0, `wdk-macros` 0.5.2 (all published 2026-10-26), MIT OR Apache-2.0, `rust-version` 1.91. README: "still in early stages … not yet recommended for production use"; bindgen needs `libclang`; builds need a WDK/eWDK environment. `wdk-sys` API subsets: base (`ntifs.h`, `ntddk.h`, `ntstrsafe.h`), WDF, GPIO, HID, parallel ports, SPB, storage, USB — **no Filter Manager**. `wdk-build` offers `Config::from_env_auto` (WDK from `WDKContentRoot` or the registry), `BuilderExt::wdk_default` (bindgen configuration), the WDM linker arguments and requires the static CRT; one driver model per Cargo workspace. | crates.io API and crate sources of the six crates; github.com/microsoft/windows-drivers-rs (README) |
| Minifilter bindings upstream | Open pull requests only: #307 "Add `fltkernel.h` to base headers", #337 "Add Filesystem API bindings using fltkernel.h and fltuserstructures.h", #359 "Minifilters Bindings", #761 "Add minifilter and WFP support with downlevel-compatible allocation"; issue #185 "Missing APIs in the library". → own bindgen over `fltKernel.h` (D-200). | github.com/microsoft/windows-drivers-rs/pulls?q=minifilter |
| WDK on GitHub runners | `windows-2022` image: Windows Driver Kit 10.1.26100.4202, WDK VS extension, LLVM 20.1.8. `windows-2025` image: WDK VS extension only, no WDK. → the driver job runs on `windows-2022` (D-207). | github.com/actions/runner-images: `images/windows/Windows2022-Readme.md`, `Windows2025-Readme.md` |
| WDK headers on Linux | NuGet packages `Microsoft.Windows.WDK.x64` 10.0.26100.4204 (km headers, `fltMgr.lib`) and `Microsoft.Windows.SDK.CPP` 10.0.26100.4188 (shared headers) give the same headers; clang 18 parses `fltKernel.h` for `x86_64-pc-windows-msvc` with `-fms-compatibility -fms-extensions` after one case-only include fix (`DriverSpecs.h`). Used only for local type checks, never committed (D-200 (f)). | api.nuget.org flat container |
| Filter Manager API | `FltRegisterFilter`/`FltStartFiltering`/`FltUnregisterFilter`; without `FilterUnloadCallback` a minifilter cannot unload; `FLT_REGISTRATION.Size`/`Version` must be `sizeof(FLT_REGISTRATION)` / `FLT_REGISTRATION_VERSION`; instance setup returns `STATUS_FLT_DO_NOT_ATTACH` to decline a volume. | learn.microsoft.com/windows-hardware/drivers/ifs/registering-the-minifilter-driver; …/ddi/fltkernel/nf-fltkernel-fltregisterfilter; …/ifs/loading-and-unloading |
| Message-notify buffers | `PFLT_MESSAGE_NOTIFY`: `InputBuffer`/`OutputBuffer` are "raw, unlocked user-mode buffer[s] … must only be accessed from within a **try/except** block"; FltMgr probes but does not align them. Rust has no SEH → the driver copies input with `MmCopyMemory` and never writes the output (D-203). | learn.microsoft.com/windows-hardware/drivers/ddi/fltkernel/nc-fltkernel-pflt_message_notify |
| `MmCopyMemory` | Windows 8.1+, IRQL ≤ APC_LEVEL; with `MM_COPY_MEMORY_VIRTUAL` the source may be a user address of the current process; for allocations the caller does not control it "might fail or might return inconsistent data, but will not cause a system crash"; target must be non-paged; returns an error and the copied byte count on partial copies. | learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmcopymemory |
| Name queries in section sync | `FltGetFileNameInformation` (≤ APC_LEVEL) fails with `STATUS_FLT_INVALID_NAME_REQUEST` (unless served from the name cache) in the paging path, with a non-null `TopLevelIrp`, in the *post*-operation of `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` and when all APCs are disabled; the pre-operation is allowed. `FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP` tries the cache first. | learn.microsoft.com/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltgetfilenameinformation |
| Minifilter INF | Microsoft sample `avscan.inf`: class `ContentScreener`, downlevel sections for Windows 10 (`DestinationDirs` 12, `Instances` under the service key), driver-store sections for builds ≥ 25952, `DefaultUninstall` with `LegacyUninstall=1` and `DelService …,0x200`. Anti-virus class: `AntiVirus` {b1d1a169-c54f-4379-81db-bee7d88d7454}, load-order group "FSFilter Anti-Virus", altitude range 320000–329999. | github.com/microsoft/Windows-driver-samples/blob/main/filesys/miniFilter/avscan/avscan.inf; learn.microsoft.com/windows-hardware/drivers/ifs/allocated-altitudes; …/ifs/file-system-filter-driver-classes-and-class-guids |

## 7b. Phase 10 user-mode side research (filter communication ports, ELAM, Antimalware-PPL, ETW-TI; 2026-11-30)

User-mode side of the Phase 10 minifilter (`av-driver-proto` and the user-mode port client; D-210, D-213; PHASE10_PLAN WP B5). Web
sources fetched 2026-11-30; [?] = unverified, to be confirmed in the test-signing VM.

| Topic | Finding | Source |
|---|---|---|
| Server port | `FltCreateCommunicationPort` requires `OBJ_KERNEL_HANDLE`, a security descriptor (`FltBuildDefaultSecurityDescriptor(FLT_PORT_ALL_ACCESS)` = SYSTEM and Administrators), a unique name and `MaxConnections > 0`; `ConnectNotify` receives the client's connection context; `PASSIVE_LEVEL`. | learn.microsoft.com/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltcreatecommunicationport |
| Driver → service | `FltSendMessage` (`<= APC_LEVEL`): the timeout is in 100 ns units (negative = relative) and covers delivery **and** reply; on expiry it returns `STATUS_TIMEOUT`, a **success** code (an `NT_SUCCESS` check alone misses it); a `NULL` timeout waits forever. The reply buffer must be sized as the padded C structure (`FILTER_REPLY_HEADER` + data), otherwise `STATUS_BUFFER_OVERFLOW`. | learn.microsoft.com/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltsendmessage |
| Client side | `FilterConnectCommunicationPort(name, options, context, WORD size, sa, &handle)`; `FLT_PORT_FLAG_SYNC_HANDLE` (Windows 8.1+) makes the handle synchronous — on such a handle the I/O manager serializes calls, so a pending `FilterGetMessage` would hold back `FilterReplyMessage` from other threads; the overlapped default is used (as in Microsoft's `scanner` minifilter sample: overlapped gets, synchronous replies). `FilterGetMessage` returns `HRESULT_FROM_WIN32(ERROR_IO_PENDING)` with an `OVERLAPPED`; the buffer starts with `FILTER_MESSAGE_HEADER` (`ReplyLength`, `MessageId`; 16 bytes on x64, as is `FILTER_REPLY_HEADER`: `Status`, `MessageId`). Whether the transferred byte count includes the header is not documented [?] → the client accepts both readings only when they match the message's own length field. A reply the driver no longer waits for fails with `ERROR_FLT_NO_WAITER_FOR_REPLY` (0x801F0020). | learn.microsoft.com/windows/win32/api/fltuser/nf-fltuser-filterconnectcommunicationport; …/nf-fltuser-filtergetmessage; github.com/microsoft/Windows-driver-samples (filesys/miniFilter/scanner) |
| ELAM in test mode | Microsoft's HLK ELAM prerequisites: with `bcdedit /set testsigning on` and Secure Boot off (or Secure Boot debugging), "the system validates the signature and verifies EKUs, but does not verify the certificate chain"; the self-signed test certificate needs EKUs 1.3.6.1.5.5.7.3.3 (code signing) and 1.3.6.1.4.1.311.61.4.1 (Early Launch). Boot-start drivers need an embedded signature; SHA-1 file hashes make `InstallELAMCertificateInfo` fail with error 577 (forum report [?]). ELAM limits: 0.5 ms per image, 50 ms for all, 128 kB footprint; boot-image classification only (`BdCbInitializeImage`: known good/bad/unknown); signature data under `HKLM\ELAM\<Vendor>`, must be signed by the vendor. Production: Microsoft ELAM signing (MVI) only. | learn.microsoft.com/windows-hardware/test/hlk/testref/early-launch-antimalware-testing-prerequisites; …/drivers/install/elam-driver-requirements; community.osr.com (InstallELAMCertificateInfo with a test certificate) |
| Antimalware-PPL service | Needs an installed ELAM driver whose `MSElamCertInfoID` resource lists the SHA-256 hash of the certificate signing the service EXE (page-hash signed) and every non-Windows DLL it loads; registration by reboot or `InstallELAMCertificateInfo`, then `ChangeServiceConfig2(SERVICE_CONFIG_LAUNCH_PROTECTED, SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT)`. A protected service has no UI, admins cannot stop or reconfigure it (only the service itself can unprotect itself — matters for "clean after uninstall"), protected children need `CREATE_PROTECTED_PROCESS` + `PROTECTION_LEVEL_SAME` and the same signer; the documentation says a self-signed certificate without a chain to a known root "will not work" for protected children. End-to-end with only test certificates is not confirmed by Microsoft [?] → VM experiment. | learn.microsoft.com/windows/win32/services/protecting-anti-malware-services- |
| ETW Threat-Intelligence | No official consumer documentation; consistent third-party research: the `Microsoft-Windows-Threat-Intelligence` session may only be consumed by an Antimalware-PPL (or higher) process; the provider is registered in the kernel. So ETW-TI is reachable in the VM only if the PPL experiment succeeds [?]. | specterops.io/blog/2023/03/15/uncovering-windows-events; blog.trailofbits.com/2023/11/22/etw-internals-for-security-research-and-forensics |
| Test-signed driver limits | Loads only with test signing (or a kernel debugger), Secure Boot off; production needs attestation/WHQL signing through the Partner Center. `ObRegisterCallbacks` (handle protection) and `PsSetCreateProcessNotifyRoutineEx` (can fail a process creation) require the image flag `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (`/INTEGRITYCHECK`), which test signing satisfies. Pre-execution blocking in a minifilter: `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` with `SyncType == SyncTypeCreateSection` and an executable `PageProtection`. [?] items are for the plan of the driver lane. | learn.microsoft.com/windows-hardware/drivers/install/test-signing; …/ddi/wdm/nf-wdm-obregistercallbacks |

## 8. Local dynamic analysis on a Windows PC: CAPE and Windows Sandbox (2026-12-02)

Question: how can a user run a CAPE-like dynamic analysis isolated on their own Windows PC, so
that "Submit to sandbox" works without a separate server? Used by `docs/WSB_PLAN.md` (D-420..).
Sources checked on 2026-12-02.

| Topic | Finding | Source |
|---|---|---|
| CAPEv2 host | Linux only; Ubuntu LTS is the reference (the installer branches on jammy/noble). KVM recommended: `installer/kvm-qemu.sh all <user>` (the `<WOOT>` hardware-string placeholders must be replaced first), then `installer/cape2.sh base cape`, then a reboot. Uses `uv` with Python 3.14; rolling release without versions. MongoDB 8 needs a CPU with AVX. | https://capev2.readthedocs.io/en/latest/installation/host/installation.html, https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/cape2.sh |
| CAPEv2 guest | Windows 10 or later, Python 3.10–3.14, 7-Zip, `agent.py` started at logon; anti-detection with libvirt `-cpu host,-hypervisor`; exactly one snapshot taken in the running state (QCOW2). | https://capev2.readthedocs.io/en/latest/installation/guest/requirements.html, https://capev2.readthedocs.io/en/latest/installation/guest/saving.html |
| CAPEv2 REST | Token from `POST /apiv2/api-token-auth/`, then `Authorization: Token <key>`; `POST /apiv2/tasks/create/file/` with multipart field `file` (matches the client of D-184). | https://capev2.readthedocs.io/en/latest/usage/api.html |
| CAPE on a Windows PC | Recommended: a Hyper-V generation-2 Ubuntu 24.04 VM with nested virtualization (`Set-VMProcessor -VMName <vm> -ExposeVirtualizationExtensions $true` while the VM is off). Intel VT-x with EPT on Windows 10 or later with VM configuration 8.0+; AMD only on Windows 11 with configuration 9.3+; Pro edition or higher. Static memory (8 GB), 4 vCPU, about 100 GB disk. Microsoft calls third-party hypervisors inside Hyper-V "not supported", but KVM works there. | https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enable-nested-virtualization |
| Network isolation | An **internal** Hyper-V switch: only the host and the VM reach each other, no route to the LAN; CAPE's API bound to that interface only; no shared folders, no Enhanced Session. | same |
| Rejected options | WSL2 with nested KVM (no evidence that CAPE works there, weaker isolation, idle shutdowns); VirtualBox or VMware nested on the host (need VBS/HVCI/Hyper-V turned off); DRAKVUF (Xen only); CAPE natively on Windows (does not exist); Windows Home (neither Hyper-V nor Windows Sandbox). | research summary |
| Effort and breakage | Setup about 1.5–3 h. Most frequent breakage: rolling-release drift, snapshot/agent state, nested virtualization not exposed, libvirt networking, a CPU without AVX. The user must supply the Windows guest ISO and licence. | research summary |
| Windows Sandbox | Pro/Enterprise/Education only; one instance at a time; networking **on** by default (disabled in the `.wsb`); a fresh instance on every launch; no snapshot API. `.wsb` options: `vGPU`, `Networking`, `MappedFolders` (`HostFolder`, `SandboxFolder`, `ReadOnly`), `LogonCommand`, `AudioInput`, `VideoInput`, `ProtectedClient`, `PrinterRedirection`, `ClipboardRedirection`, `MemoryInMB`. | https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file |

## 9. HydraDragon Antivirus review (Phase 13 WP 8; 2026-12-04)

Source: `HydraDragonAntivirus/HydraDragonAntivirus` README and LICENSE (master, fetched 2026-12-04).
The licence is **GPL-2.0**. OpenAV takes **ideas only, no code**, because its dependencies stay
free of GPL (D-04). Several of the projects HydraDragon builds on carry their own licences
(Cisco Talos MBRFilter, Owlyshield, OpenEDR, Sanctum); each must be checked before anything more
than an idea is used.

| HydraDragon approach | What it means for OpenAV (Phase 13 plan) |
|---|---|
| **MBRFilter** as a `SERVICE_BOOT_START` upper filter of the disk stack, active from the first moment the disk stack starts | Confirms WP 6: an upper filter on the disk class, boot-start, denying sector-0/GPT writes. A misconfigured boot filter gives "Inaccessible Boot Device", so WP 6 needs fail-open, VM tests first and a documented recovery (`bcdedit`/WinRE to remove the filter value). |
| **ELAM and test signing:** the README says WDK test signing is not sufficient for ELAM drivers, that ELAM cannot auto-start in test-signing mode, and that they use a delayed antivirus start instead | Conflicts with §7b (Microsoft's HLK prerequisites: in test mode the signature and EKUs are checked, the chain is not). WP 7 therefore starts with the VM experiment and keeps both outcomes open. If ELAM does not load in test mode, PPL-AM is out of reach without Microsoft signing (D-100/D-101). **Resolved (D-446):** on the disposable CI runner (test signing on, Secure Boot off) `InstallELAMCertificateInfo` accepts a test-signed ELAM driver whose resource names a throw-away certificate with the Early Launch EKU, and a page-hash signed `av-service.exe` starts as PPL-AntiMalware-Light without a reboot (§7b holds for this path). The boot-time start of the ELAM driver in test mode is still to be seen in the VM. |
| **Protected launcher:** the driver checks the origin of termination requests (`ObRegisterCallbacks`) | OpenAV already does this (handle protection, D-206). |
| **"Zero-disk rule architecture":** kernel drivers do not read rules or exclusions from disk paths, so pre-created folders and poisoned files cannot steer them | OpenAV's driver gets its decisions over the filter port and reads no rule files. The block list of WP 2 must follow the same idea: the service sends it over the port, and the driver never reads it from disk. |
| **Directory squatting:** malware pre-creates the install folder with its own ACLs before installation | WP 9: the installer refuses an existing `%ProgramFiles%\OpenAV` that it did not create, unless its owner and ACL match what the service accepts (D-231), instead of copying into it. |
| **Owlyshield** ransomware filter (minifilter I/O features with a model), no automatic file restore | OpenAV's rollback (backup cache, remediation journal) is an advantage to keep. A pre-write freeze (WP 5) narrows the window before rollback is needed. |
| **ClamAV databases** shipped in the installer | A large signature source to consider after WP 1. Its database licence and redistribution terms must be checked first (to verify). |
| **Near-zero false positives first:** a lower detection rate rather than false positives | The same rule as OpenAV's (the System32 calibration step blocks CI). |
| **Safe Mode guard** and **QUIC blocking** (UDP 443) so that TLS stays inspectable | Ideas for later network and self-protection work; not in Phase 13. |
