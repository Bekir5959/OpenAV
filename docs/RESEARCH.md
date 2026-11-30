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
| ML training | `perpetual` 2.5.0 (primary), `forust-ml` 0.8.1 (cross-check) | `lightgbm3` (C++ FFI) — a candidate as a training-only side component (memory-efficient u8 binning) | Pure Rust, monotonic constraints, early stopping, missing values, serde. No large-scale benchmark [?]; f64 input → memory. The version must be pinned (the 3.0.0-rc history is odd). |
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
