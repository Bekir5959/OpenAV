# Plan additions — Addendum (HydraDragon)

> Source: review of the HydraDragonAntivirus project (2026-11-28).
>
> **Status: proposal — awaiting approval** (`docs/PROJECT_BRIEF.md` §2 rule 1 — "plan
> first, wait for approval"). Nothing here changes
> the phase order or any accepted decision. Existing plan items are kept; this file only adds.
>
> **Licence boundary.** HydraDragonAntivirus is GPL-2.0/AGPL-3.0. Per D-04 **no code is copied and
> no code is read-and-rewritten**; only ideas/approaches from the review summary are taken, and any
> implementation is clean-room. Its source was not opened while writing this plan.
>
> Constraints respected: Rust first, no Python, no `ort`/ONNX in the agent, x86-64-v1, Windows 10
> 22H2, MIT OR Apache-2.0, no GPL/AGPL/LGPL dependencies in the product workspace. Crate facts were
> verified on crates.io/GitHub on 2026-11-28 by research agents; unverified facts carry **[?]**.
> Emulator licensing follows option **"A"** (decided 2026-11-28): the product stays MIT/Apache;
> Unicorn may only run as a **separate, optional GPLv2 helper process** (see item 12).
>
> **Update (D-63):** the project licence is now AGPL-3.0-or-later (with a §7 additional permission
> for Windows components and UnRAR); "MIT OR Apache-2.0" and "the product stays MIT/Apache" above
> and the "(MIT OR Apache-2.0)" licence of `av-emu` in H-12 are superseded. The Unicorn helper stays
> a separate GPL-2.0 program (aggregate, P-HD-2), but it can no longer link `av-emu` "under the MIT
> arm": the protocol it speaks must come from a permissive protocol crate (as `av-rar-proto` for
> RAR, `docs/RAR_WORKER_PLAN.md`) — to be decided in the Phase 6.5 plan.

Legend — **Status**: ✅ present (verified in code) · 🟡 partial / planned but not implemented · ❌ absent.
**4Q** = THREAT_MODEL questions: **E**vasion · **W**eaponization · **F**ailure · **B**lind spot.

## 0. Corrections to the "already present" list in the review input

Verified against the code on 2026-11-28 (`crates/*`):

| Claimed present | Actual | Evidence |
|---|---|---|
| `ScanStatus` | ✅ present | `av-core/src/status.rs` |
| Per-source score caps | ✅ present | `Policy::source_caps`, `decide()` |
| `SIG-HASH-MISMATCH` | ✅ present | `av-sig/src/signals.rs` |
| Archive budgets | ✅ present | `Budget`/`BudgetReader`, `archive::walk` |
| names / RTLO (also on archive members) | ✅ present | `engine.rs` calls `names::check_name` for every object incl. entries |
| >limit file not reported clean | ✅ present | prefix scanned + `Partial` (`engine::tests::oversized_file_is_partial_not_unscanned`) |
| Monotone ML model | 🟡 **planned only** | `docs/RESEARCH.md` §4; `av-ml` is an empty crate |
| Own tree evaluator | 🟡 **planned only** | D-13; `av-ml` empty |
| Ed25519 updates | 🟡 **planned only** | Phase 9; `av-update` empty |
| Archive scan of PE overlay / SFX | 🟡 **planned only** | listed in PHASE1_PLAN v0.2 additions, **not implemented** (`engine.rs` has no overlay handling) |

## 1. Static scanning / decision (Phase 1–1.5; `av-core`, `av-scan`, `av-sig`)

### H-1 Cheap-to-expensive ordering with early exit
- **Idea:** order layers by cost; stop early on a known-clean hash or trusted signer — but **only if no harmful signal exists so far** (a whitelist never clears a detection).
- **Status:** ❌ (engine runs all layers; YARA always runs).
- **Proposal:** explicit stage list in `engine` (hash DB → file type → names → YARA → PE/sig → ML → emulation). An *allow* source (clean-hash DB, trusted-signer list H-5) may skip **only** expensive later stages (ML, emulation, deep archive recursion), never YARA/hash, and only when the harmful score so far is 0; record `skipped_stages` in the report.
- **Phase/crate:** 1.5 · `av-scan::engine`, `av-core` (new `Direction::Allow`? — prefer a separate allow list outside `decide`).
- **Deps/licence:** none.
- **4Q:** E: attacker signs with a stolen-but-trusted cert to skip ML/emulation → keep YARA/hash mandatory, signer list revocable (H-5). W: poisoning the clean-hash list via updates → signed updates (Phase 9). F: skipped stage hides a later-added rule → rescan on rule update. B: none new.
- **Acceptance/test:** EICAR inside a file signed by an allow-listed signer is still Malicious; a clean allow-listed file skips ML/emulation (report lists skipped stages); perf benchmark shows ≥ 30 % less CPU on System32.
- **Priority:** Medium.

### H-2 "Unknown" verdict
- **Idea:** no detection + unsigned file → not "Clean" but "Unknown".
- **Status:** ❌ (`Verdict::{Clean, Suspicious, Malicious}`; `ScanStatus` covers *incomplete* scans, not *unknown reputation*).
- **Proposal (decision question):** keep `Verdict` unchanged and add a separate `Reputation { Known, Unknown }` (or `trust: Option<Trust>`) dimension in the report: Unknown = no allow-list hit, no valid signature, not seen before. Rationale: changing `Verdict` would break `decide()` semantics and exit codes; a separate axis keeps D-21's "status ≠ verdict" pattern.
- **Phase/crate:** 1.5 · `av-core`, `av-scan::engine`, `av-cli` (human label "clean (unknown)").
- **Deps/licence:** none.
- **4Q:** E: none. W: none. F: "Unknown" fatigue — most user files are unsigned → never alarm on Unknown alone; use it for prioritisation (real-time queue, sandbox/emulation selection). B: none.
- **Acceptance/test:** unsigned clean text file → Clean + Unknown; MS-signed clean file → Clean + Known; exit code unchanged (0).
- **Priority:** Medium.

### H-3 File-type gate for heavy layers
- **Idea:** skip heavy layers on unrecognised content.
- **Status:** 🟡 (PE analysis/signature only for PE/MZ; archive walk only for containers; YARA runs on everything).
- **Proposal:** gate only *type-specific* heavy layers (PE analysis, emulation, ML-PE, script AST); **YARA and hash always run** on every object. Unknown-type files above a size threshold get a cheap entropy/magic probe instead of skipping entirely.
- **Phase/crate:** 1.5 · `av-scan::engine`.
- **Deps/licence:** none.
- **4Q:** E: **main risk** — polyglots / corrupted headers to dodge the gate (e.g. PE with damaged MZ, ZIP with prepended junk) → gate on *any* matching magic anywhere in the first N KiB + overlay probing (H-9b); log gate decisions. W: none. F: FN on novel formats. B: formats we don't recognise at all.
- **Acceptance/test:** PE with 1 KiB junk prefix still gets PE analysis via carving; text file skips PE/emulation but YARA still matches EICAR_EMBEDDED.
- **Priority:** Low.

### H-4 Rule/signature-file exemption
- **Idea:** `.yar` and signature DB files are exempt from content layers after the hash layer (FP prevention).
- **Status:** ❌ (our own `eicar.yar` is hex-encoded, so no self-FP today).
- **Proposal:** exemption only for files whose **content parses as a valid rule pack / signed DB of ours** (not by extension), and only for content layers (YARA strings, ML); hash DB still applies; status records `exempt: rule-pack`.
- **Phase/crate:** 1.5 · `av-scan::engine`, `av-update` (signed-pack check, Phase 9).
- **Deps/licence:** none.
- **4Q:** E: **attacker names malware `x.yar`** → extension never suffices; require successful rule compilation or signature. W: none. F: third-party YARA collections flagged → acceptable as Suspicious only. B: payload hidden in a valid rule file's comments → hash layer + size cap.
- **Acceptance/test:** EICAR saved as `rules.yar` → still Malicious; our compiled rule pack with EICAR hex → Clean.
- **Priority:** Low.

### H-5 Signer lists: trusted / PUA / malicious (stolen certs)
- **Idea:** signer reputation lists as an extra signal on top of WinVerifyTrust.
- **Status:** 🟡 (`SIG-VALID`, `SIG-VALID-MICROSOFT`; no signer lists).
- **Proposal:** signed list of (subject, issuer, serial, thumbprint) with category `trusted|pua|revoked-malicious`; malicious → `SIG-SIGNER-BLOCKLIST` (Malicious, decisive only if thumbprint exact match); PUA → Suspicious; trusted → allow-source for H-1 only (never Benign beyond the existing cap).
- **Phase/crate:** 1.5 · `av-sig`, data via `av-update`.
- **Deps/licence:** none (data: own list; public stolen-cert lists — terms [?]).
- **4Q:** E: re-signing with a fresh cert. W: list poisoning → signed updates. F: revoked-but-legit old software. B: catalog-signed files expose no embedded signer (use OS signer name).
- **Acceptance/test:** fixture PE signed by a test cert on the block list → Malicious; on the trusted list → skip ML.
- **Priority:** Medium.

### H-6 Probabilistic filters for large hash/URL lists
- **Idea:** XOR/BinaryFuse and Bloom filters vs today's `HashSet`.
- **Status:** ❌ (`HashDb` = `HashMap<[u8;32], String>`).
- **Proposal:** at 10 M SHA-256 entries: `HashSet` ≈ 554 MB, sorted mmap'd `[u8;32]` file ≈ 0 resident (320 MB on disk), BinaryFuse16 ≈ 22.6 MB at 1/65 536 FP, BinaryFuse8 ≈ 11.3 MB at 0.39 % FP, Bloom 1 % ≈ 12 MB. Plan: BinaryFuse16 front filter on the first 8 bytes (u64) + exact binary search in a sorted, mmap'd 32-byte-record file. Rebuild per signed update (filters are immutable; dedupe keys first). Fits a low-memory desktop target easily.
- **Phase/crate:** 1.5 (hash DB), later URL lists (network phase) · `av-scan::hashdb`.
- **Deps/licence:** `xorf` 0.13.0 MIT (verified, active); `memmap2` 0.9.12 MIT/Apache (verified, already in tree); optional `fastbloom` 0.17.0 MIT/Apache (verified).
- **4Q:** E: none (exact check after filter). W: crafted DB to make construction fail → construction in `av-update`, signed artefact. F: mmap'd file changed underneath → open with write-deny sharing, verify signature/hash before mapping. B: none.
- **Acceptance/test:** 10 M synthetic hashes: lookup ≤ 2 µs median, RSS < 64 MB; zero false matches after exact check; fuzz the on-disk index parser.
- **Priority:** Medium.

### H-7 Own declarative signature format (YAML) — complement to YARA-X
- **Idea:** conditions over strings, PE imports/exports/sections, entropy, file type, later emulation API traces; any/all; 0–100 score; single-pass Aho-Corasick.
- **Status:** ❌ (YARA-X only; behaviour rule format planned in RULES.md §2 as TOML).
- **Proposal:** use **TOML** (consistent with RULES.md §2 and avoiding a YAML parser dependency) for a "structured signature" format whose primitives are *facts we already compute* (`PeFacts`, file type, entropy, signature status, later emulation trace) — things YARA cannot see without modules. Strings stay in YARA; structured facts go here. Single-pass multi-pattern via `aho-corasick` only for the few literal strings this format allows. Same meta fields as YARA rules (`id`, `verdict`, `confidence`, `score`, `attack`, `description`, `false_positives`).
- **Phase/crate:** 1.5 (static facts), extended in 6.5 (emulation traces) · `av-scan::sigrules` (new module).
- **Deps/licence:** `aho-corasick` 1.1.5 Unlicense OR MIT (verified; already in tree); TOML parser (`toml` crate, MIT/Apache [?] — verify at implementation).
- **4Q:** E: rules tied to exact section names → prefer behavioural facts. W: malicious rule pack → signed packs. F: rule FP → FP-set test before release (T-36). B: none.
- **Acceptance/test:** a rule "packer section + few imports + high entropy" fires on a synthetic packed PE fixture; rules check command validates schema; fuzz the rule parser.
- **Priority:** Low (YARA-X covers most needs; revisit after ML).

### H-8 Fuzzy hashes: TLSH; icon pHash
- **Idea:** TLSH for family variants; DCT perceptual hash of icons for fake-icon executables.
- **Status:** ❌.
- **Proposal:** TLSH distance against a signed family list → Suspicious with score by distance band (never decisive). Icon pHash: extract the largest `RT_GROUP_ICON` image (own small code over goblin's resource walk), compare with hashes of common document/app icons (PDF, Word, folder) → `PE-ICON-MASQUERADE` when an EXE uses a document icon. **ssdeep is excluded** (all Rust crates GPL).
- **Phase/crate:** 1.5 · `av-scan::fuzzy` (new), `av-scan::pe` (icon extraction).
- **Deps/licence:** `tlsh2` 1.1.0 Apache-2.0 OR BSD-3 (verified; pure Rust); `image_hasher` 3.1.1 MIT/Apache (verified) + `image` 0.25.10 MIT/Apache (only `ico`,`png`,`bmp` features; new untrusted parser → fuzz + worker) — or a hand-written 32×32 DCT to avoid `image` [preferred]. ssdeep/ffuzzy/libfuzzy: **GPL — rejected**.
- **4Q:** E: TLSH evasion by padding/reordering → band thresholds, combine with other sources. W: icon parser bugs → fuzz + worker. F: legit installers using document-like icons → Suspicious only, capped. B: none.
- **Acceptance/test:** TLSH of a fixture vs its 1-byte-modified copy within threshold; EXE fixture with a PDF-like icon → `PE-ICON-MASQUERADE`; fuzz `pe_icon_extract`.
- **Priority:** Medium (TLSH), Low (icon pHash).

### H-9 Heuristics (validated PE only)
- **(a) Trailing null/zero padding (file bloating):** if a PE ends in > N MiB of a single repeated byte, trim it and rescan the trimmed image (status records `trimmed`), emit `PE-BLOAT` (Suspicious, small). Brief §5 "huge file bloating". **Status:** ❌.
- **(b) Embedded PE / binder in overlay; legitimate SFX silent:** carve the overlay (excluding the certificate table) for MZ/PE and archive magics; recurse into carved objects (this also delivers the planned-but-missing "archive in overlay/SFX" item). Known SFX stubs (signed 7-Zip/WinRAR/Inno/NSIS) → no signal, but content is still scanned. **Status:** 🟡 planned, not implemented.
- **Phase/crate:** 1.5 · `av-scan::pe`, `av-scan::engine`.
- **Deps/licence:** none.
- **4Q:** E: padding with pseudo-random bytes instead of zeros → combine with size-vs-entropy rule; split payload across overlay chunks. W: none. F: installers with large overlays → SFX allow-list by signer. B: payloads encrypted in the overlay → emulation (6.5).
- **Acceptance/test:** EICAR appended to a minimal PE overlay → detected at path `x.exe / <overlay:0x…>`; 300 MiB zero-padded PE → trimmed and scanned within budget; signed SFX fixture → no signal.
- **Priority:** **High** (b), Medium (a).

### H-10 Archive member dedup; name checks on members
- **Idea:** scan identical members once; RLO/double-extension on member names.
- **Status:** names on members ✅ (verified); dedup ❌ (each member scanned; signals deduped by `decide`, CPU not saved).
- **Proposal:** per-top-level-file cache keyed by member SHA-256 → reuse the child report (marked `duplicate_of`); bounded map size.
- **Phase/crate:** 1.5 · `av-scan::engine`.
- **Deps/licence:** none.
- **4Q:** E: none. W: hash-collision DoS → SHA-256. F: cache memory → bounded. B: none.
- **Acceptance/test:** zip with 1 000 identical members → one YARA scan (counter), report lists duplicates.
- **Priority:** Low.

### H-11 Explainability: byte ranges of matches
- **Idea:** the report includes the matched byte range.
- **Status:** ❌ (signals carry ids/reasons only).
- **Proposal:** optional `evidence: Vec<{offset, length, pattern_id}>` on YARA signals (bounded count, never the bytes themselves), and offsets for PE heuristics (section index, overlay offset).
- **Phase/crate:** 1.5 · `av-core::Signal` (additive field), `av-scan::yara`.
- **Deps/licence:** none (yara-x exposes match ranges).
- **4Q:** E: none. W: report size inflation → caps. F: none. B: none.
- **Acceptance/test:** EICAR report shows offset 0, length 68; JSON schema version bump.
- **Priority:** Medium.

## 2. Emulation — proposed new sub-phase **6.5** (crate `av-emu`)

Placed **after Phase 6 (memory scanner)** and **before Phase 7 (ML)**, because ML v2 (item 15) uses
emulation output. Phase order is unchanged; 6.5 is inserted between existing phases.

### H-12 x86/x64 user-mode emulation inside the worker, with budgets
- **Idea:** fake TEB/PEB/LDR, fake modules + API hooks; on write→execute dump the image, rebuild imports, rescan; bounded API-call trace for the rule engine.
- **Status:** ❌.
- **Proposal (option "A", decided 2026-11-28):**
  - **`av-emu` (MIT OR Apache-2.0):** an engine-neutral *emulation provider* interface: request = file bytes + limits (instructions, wall time, memory, max dumps, max trace entries); response = dumped regions (bounded), API trace (bounded), events (W→X, self-modification, exception), status. Versioned, length-prefixed CBOR/JSON frames; domain-level only (never a mirror of a CPU-emulator API). Documented in `docs/` so any backend can implement it.
  - **Default in-policy backend:** **libmwemu** (crate `libmwemu`, Apache-2.0, 1.0.2 2026-11-14, pure Rust on `iced-x86`, PE32/PE32+ loader + Windows API emulation, MSRV 1.95 — verified by research; families marked "partial" upstream). Runs inside the AppContainer worker.
  - **Optional backend: `av-emu-unicorn`** — a **separate program** in its **own repository or excluded workspace**, licensed **GPL-2.0**, linking `unicorn-engine` 2.1.5 (GPL-2.0, active). Talks to the product only through the documented protocol over stdin/stdout; shipped as a distinct file with its GPL text and complete corresponding source (public tag + source archive). Per the FSF GPL FAQ (MereAggregation, GPLPlugins, GPLInProprietarySystem), fork/exec + pipes with domain-level messages is the "separate programs" case; this is **not legal advice** and has not been tested in court.
    - Helper constraints: no Apache-2.0-only crates in its dependency tree (Apache-2.0 is incompatible with GPLv2); our own code inside it is used under the MIT arm; its own `deny.toml`; dynamic CRT considered for the helper (GPLv2 §3 system-library grey area [?]); build only `arch_x86`.
    - Product constraints: works without the helper (status `emulation unavailable`, never a failure, never "clean"); verifies the helper's hash/signature before launch; one process per sample; job object (memory/CPU/time caps, kill-on-close), AppContainer, low integrity; TCG JIT prevents ACG — other mitigations on.
  - **Fallback/research backend:** own minimal interpreter over `iced-x86` (MIT) for narrow tasks (EPO stub decoding, item 13) if libmwemu is insufficient.
- **Phase/crate:** 6.5 · `av-emu` (+ worker integration), separate repo `av-emu-unicorn`.
- **Deps/licence:** `libmwemu` Apache-2.0 (verified); `iced-x86` 1.22.0 MIT (verified); `unicorn-engine` 2.1.5 **GPL-2.0 (verified) — helper only, never in the product workspace**; `icicle-emu` MIT/Apache but git-only (conflicts with `allow-git = []`) — not now.
- **4Q:** E: anti-emulation (unsupported instructions, `rdtsc`/timing, CPUID/hypervisor bits, incomplete PEB fields, API constants, sleep/instruction-count exhaustion, exception-driven flow, SMC across translation blocks) → emulation is a signal source only; budget exhaustion = `Partial`, not clean. W: emulator memory-corruption (Unicorn CVE-2021-44078 sandbox escape, CVE-2022-29692 UAF, 2025–2026 heap overflows) → worker/helper sandbox + one process per sample + fuzzing both protocol ends (service-side decoder first). F: CPU blow-up → instruction/time caps; FPs from unpacked legitimate packers → item 14. B: kernel-mode/drivers, .NET IL, scripts (not emulated).
- **Acceptance/test:** UPX-packed harmless test program (own build) unpacked by emulation and rescanned; synthetic W→X stub dumps a region containing EICAR → detected at `x.exe / <emu-dump:0x…>`; helper absent → `Partial: emulation unavailable`; protocol decoder fuzz target `emu_protocol`.
- **Priority:** **High** (interface + libmwemu), Medium (Unicorn helper).

### H-13 File-infector (virus) detection
- **Idea:** entry point in the last section, or EPO (a host `call/jmp rel32` redirected there); emulating from that point self-decrypts and runs → virus; scan the decrypted body.
- **Status:** 🟡 — implemented in Phase 6.5 WP E (D-117..D-119): `av-scan::pe::infector` candidates (entry point in the last section, host `call`/`jmp rel32` into it, unpacked-looking host, `Unknown` reputation), emulation from the candidate, `VIRUS-SELF-DECRYPT` (Suspicious, 40) and the decrypted body scanned as an `<emu-dump:0x…>` child; the acceptance uses in-memory testkit hosts instead of an executable simulator; Windows CI acceptance still to run.
- **Proposal:** static candidate finder (`iced-x86`: entry in last section; scan host code for rel32 branches into the last/added section) → emulate from candidates with tight budgets → `VIRUS-SELF-DECRYPT` (Suspicious, high confidence) + rescan of the decrypted body. Default response stays quarantine (disinfection = item 27).
- **Phase/crate:** 6.5 · `av-emu`, `av-scan::pe`.
- **Deps/licence:** `iced-x86` MIT (verified).
- **4Q:** E: polymorphic decryptors with anti-emulation; infection in `.reloc`/caves. W: none. F: legitimate protectors (Themida-like) → Suspicious only. B: infected DLLs loaded only via exports.
- **Acceptance/test:** own harmless "infector simulator" (adds a section + EPO jump to a stub that XOR-decodes the EICAR string in memory; never self-replicates; `simulators/`, VM lock) → detected.
- **Priority:** Medium.

### H-14 "Packed ≥ threshold but unpacked is clean" → FP hint
- **Idea:** downgrade packer heuristics when the unpacked image scans clean.
- **Status:** ❌.
- **Proposal:** if emulation unpacks and the unpacked image yields no harmful signals, add an `Info` signal `EMU-UNPACKED-CLEAN` and cap `PE-PACKER-*` contribution; record in report. Never turns Malicious into Clean.
- **Phase/crate:** 6.5 · `av-scan::engine`, `av-emu`.
- **4Q:** E: payload staged after a second unpack layer → budgets + layered dumps. W: none. F: none. B: same as H-12.
- **Acceptance/test:** UPX-packed clean fixture → no Suspicious verdict; packed EICAR-in-memory fixture → Malicious.
- **Priority:** Medium.

## 3. ML (Phase 7; `av-ml`, `av-train`)

### H-15 Shell + inner + meta feature vector (v2)
- **Idea:** v1 = EMBER baseline; v2 = shell (file) + inner (emulation-unpacked payload or installer/archive contents) + meta (where the inner came from); the model learns which to trust.
- **Status:** 🟡 v1 planned (RESEARCH §3, D-13); v2 ❌.
- **Proposal:** v1 exactly as planned (EMBER v3 features, Rust trainer, own tree evaluator). v2 = concatenated vectors + provenance one-hot. **EMBER contains only the outer file's features — v2 needs our own labelled corpus** (built in the isolated VM from public, licence-compatible sources; never committed; KVKK/terms respected).
- **Phase/crate:** 7 (v1), 7.x (v2) · `av-ml`, `av-train`.
- **4Q:** E: adversarial padding (monotone model planned); poisoning our own corpus. W: none. F: distribution shift. B: no inner part for non-packed files (zero vector + flag).
- **Acceptance/test:** v1: report AUC / TPR at 1e-3 FPR / latency (brief §8); v2: ablation shows gain on packed subset.
- **Priority:** Medium (v1 High as already planned).

### H-16 Feature candidates
- Signature broken (`SIG-HASH-MISMATCH` as a feature) · count of embedded URLs not on the allow list · emulation-trace strings · **string reputation** = sorted u64 hash file + block index + binary search, not loaded into RAM (100 M entries: 800 MB file, ~1.6 MB index at 4 KiB blocks — fits the low-memory target).
- **Status:** ❌. **Deps/licence:** `memmap2` (verified) or plain positioned reads; `fst` only for string/URL sets (not random hashes). **Priority:** Medium.
- **4Q:** E: URL obfuscation. W: reputation DB poisoning → signed updates. F: stale reputation. B: none.
- **Acceptance/test:** index lookup ≤ 20 µs cold, resident < 16 MB for 100 M entries.

### H-17 Same feature extractor for training and scanning
- **Status:** 🟡 planned implicitly. **Proposal:** make it an explicit rule: `av-ml::features` is the only extractor; `av-train` depends on it; a golden-file parity test fails CI on drift. **Priority:** **High** (cheap, prevents silent model rot).

### H-18 Label-noise finder (`av-train` subcommand)
- **Proposal:** confident-learning algorithm from Northcutt et al. 2021 (arXiv 1911.00068), clean-room in Rust (~200 lines; cleanlab licence not verified [?], so not ported). **Priority:** Low.

### H-19 Separate models: script/JS (AST features), URL
- **Status:** ❌. **Proposal:** after v1, small GBDT models per type using the same evaluator; script features from H-20. **Priority:** Low.

## 4. Script / AMSI (Phase 5)

### H-20 AST-based JS/PowerShell deobfuscation and features
- **Idea:** AST deobfuscation; nesting-depth check before parsing (stack-overflow DoS); count hidden-call patterns like a computed member call on `o['ev'+'al']`.
- **Status:** ❌.
- **Proposal:** JS: **`boa_parser`** 0.22.0 (Unlicense OR MIT, MSRV 1.91 — verified) rather than `oxc` (0.160 needs Rust 1.98 > MSRV 1.95; usable only with an exact pin ≤ 0.151 [verified]). PowerShell: **hand-written tokenizer** (strings, backtick escapes, `-enc`/Base64, `-f` format operator, concatenation, `iex`) — the only parser option is tree-sitter-powershell, which would add first-party-built C (language-map/C-rules impact). Pre-parse bracket/paren depth scan with a hard cap; parse inside the worker with a stack-size-bounded thread; constant folding of string concatenation → feed folded strings to YARA.
- **Phase/crate:** 5 · `av-amsi` (provider), `av-scan::script` (new).
- **Deps/licence:** `boa_parser` (verified); `tree-sitter`/`tree-sitter-powershell` MIT but C — **not proposed**.
- **4Q:** E: obfuscation beyond folding (runtime-computed strings) → AMSI sees deobfuscated buffers at run time anyway. W: parser DoS → depth cap, budgets, fuzz. F: minified legit JS FP → Suspicious only. B: languages without AMSI (Bun/Deno/Python — T-32).
- **Acceptance/test:** brief §8 Phase 5: obfuscated PowerShell test script scanned in deobfuscated form; 100 000-deep nesting input rejected fast; fuzz `js_ast`, `ps_tokenize`.
- **Priority:** Medium.

## 5. Behaviour (Phase 4; `av-behavior`, `rules/`)

### H-21 Staged rules: named conditions + and/or + at_least N
- **Idea:** e.g. hollowing = suspended process + remote memory write + thread context change + resume; no single API call alarms.
- **Status:** 🟡 (RULES.md §2 draft has single `match` blocks).
- **Proposal:** extend the TOML schema with `conditions.<name>` blocks, a `logic` expression (`all`, `any`, `at_least(n, …)`), per-condition time windows and process scope (same process / parent-child / any). Correlation window state is bounded per process.
- **Phase/crate:** 4 · `av-behavior`, `rules/behavior/`, docs/RULES.md.
- **4Q:** E: splitting steps across processes/time → configurable windows, ancestry scope. W: event floods to evict state → bounded state + overflow counters (never silent). F: legit debuggers/installers → `false_positives` documentation + allow-list. B: ETW-TI absent (no direct memory-write events without PPL — D-14) → use what Kernel-Process/thread events provide; mark coverage 🟡.
- **Acceptance/test:** simulator performing the 4 steps on its own child (harmless) → rule fires; any single step alone → no alarm.
- **Priority:** **High**.

### H-22 Process-tree patterns with mandatory `mitre_attack` and `false_positives` fields
- **Status:** 🟡 (`attack` field exists in draft). **Proposal:** require `attack` (non-empty) and `false_positives` (may be "none known") — enforced by `av-cli rules check`; example rules: `cmd|powershell → vssadmin delete shadows` (T1490), Office → script host (T1204.002). **Priority:** **High**.

### H-23 "Trusted" processes stay monitored
- **Status:** ❌ (not yet built). **Proposal:** architecture rule: no static/cloud/signature verdict disables behaviour monitoring for a process (hollowing targets trusted binaries); allow lists may only lower *scores* of specific rules. **4Q:** E: injecting into trusted processes — this rule exists exactly for that. **Priority:** **High** (design rule, no cost).

### H-24 Hosts-file tampering; registry PUA/persistence checks
- **Status:** ❌ (persistence locations listed in brief §4). **Proposal:** baseline + change detection for `drivers\etc\hosts` (entries for AV/update/bank domains → Suspicious), registry persistence checks (Run/RunOnce, IFEO, Winlogon, AppInit, COM hijack) as behaviour rules + an on-demand `av-cli audit-persistence`. **Priority:** Medium.

## 6. Network (late phase — new item; no current phase owns it)

### H-25 JA3/JA3S C2 detection, CIDR lists, allow-listed top domains
- **Status:** ❌ (no network phase in the roadmap).
- **Proposal:** a **late optional sub-phase "Network telemetry" after Phase 9** (needs the service and ETW network events): compute JA3 ourselves from `tls-parser` output (spec BSD-3; JA4 client only — BSD-3; **JA4+ family under FoxIO licence forbids monetisation → avoid**); CIDR matching with `ipnet` + `prefix-trie`; registrable-domain logic with `psl` (PSL data MPL-2.0, tracked manually); explicit list of hosting/CDN suffixes that are **removed** from allow-listing (e.g. user-content hosting). Data: abuse.ch SSLBL is CC0 but its JA3 list was last updated 2021-08-03 → weak signal only; **Tranco has no explicit licence and mixes CC BY-NC / BY-SA inputs → do not redistribute; generate our own allow list** [verified terms as fetched].
- **Deps/licence:** `tls-parser` 0.12.2 MIT/Apache, `ipnet` 2.12.2, `prefix-trie` 0.10.2 MIT/Apache, `psl` 2.1.266 (all verified).
- **4Q:** E: TLS fingerprint randomisation, domain fronting, DoH. W: list poisoning. F: shared CDNs → never block on IP alone. B: QUIC/HTTP3 without TLS-over-TCP visibility.
- **Priority:** Low.

### H-26 TLS MITM proxy — **recommended: reject**
- **Proposal for DECISIONS (awaiting approval):** do not implement TLS interception. Reasons: weakens TLS for all applications (own root CA on the machine = high-value key; past AV MITM products downgraded ciphers/validation), breaks certificate pinning and banking/enterprise apps, violates privacy/data minimisation (KVKK/GDPR; we inspect personal traffic), large attack surface in a SYSTEM component, and Windows provides better hooks (AMSI, browser download MotW, ETW DNS) for our goals.
- **Priority:** decision only.

## 7. Far future

### H-27 Disinfection of infected PE files
- **Status:** ❌. **Proposal:** after H-13 matures; repair only for well-understood infectors with a validated restore of the original entry point, always on a copy, original kept in quarantine; default remains quarantine. **Priority:** Low.

## 8. Lessons to avoid

| Lesson | Our status / rule |
|---|---|
| Requiring users to disable Memory Integrity / Secure Boot / VBS to install | ✅ consistent with D-14 (driver only in test-signing VM); add an explicit rule: the product never asks users to lower platform security |
| Logs deleted on reboot | 🟡 quarantine audit log persists (hash-chained, D-40); scan/real-time logs must persist too (Phase 9 tamper-evident log) |
| Developer-specific hard-coded paths in code | ✅ none known; add an `audit` check (grep for `C:\Users\`, `/home/`) |
| Bundling many third-party EDRs; fragile install/uninstall | ✅ not planned; rule: no bundled third-party security products; uninstall leaves no drivers/services (Phase 10 acceptance "clean after uninstall") |
| Stale documentation | ✅ `docs` skill + `check-docs.sh` |
| Vulnerable drivers/components (e.g. WinDivert) | rule: no third-party kernel drivers; any new native component goes through THREAT_MODEL + audit; check against the Microsoft vulnerable driver blocklist |
| Default QUIC blocking side effects | rule for the network sub-phase: no default protocol blocking; detect and report only |
| Files above 2 GB skipped and counted as "clean" | ✅ verified: oversize → prefix scanned + `Partial`, CLI exit 3 when nothing found but incomplete (D-21, test `oversized_file_is_partial_not_unscanned`, `incomplete_scans_are_not_clean_and_exit_3`) |

## 9. Proposed new sub-phases (phase order unchanged)

| Proposal | Placement | Content |
|---|---|---|
| **Phase 1.5 — static depth** | after Phase 3 (real-time) or interleaved, before Phase 4 | H-1, H-2, H-5, H-6, H-8, H-9, H-10, H-11 |
| **Phase 6.5 — emulation** | between Phase 6 and Phase 7 | H-12, H-13, H-14 (`av-emu`, libmwemu default, optional GPL helper `av-emu-unicorn`) |
| **Network telemetry (optional)** | after Phase 9 | H-25 |

## 10. Conflicts with the existing plan (listed, not resolved)

| # | Conflict | Where | Proposed handling (needs a decision) |
|---|---|---|---|
| C-1 | Unicorn helper (GPL-2.0) vs D-04 "no GPL dependencies" | DECISIONS D-04 | Narrow aggregate carve-out (P-HD-2) or drop the helper and keep libmwemu only |
| C-2 | Review input listed "monotone model", "own tree evaluator", "Ed25519 updates" as present | §0 above | They are plans only; H-15/H-17 assume Phase 7/9 still to be built |
| C-3 | Review input listed "archive scan of overlay/SFX" as present | PHASE1_PLAN v0.2 | Not implemented; folded into H-9b (High priority) |
| C-4 | H-7 proposes YAML signatures; RULES.md §2 chose TOML for rules | docs/RULES.md | Use TOML for consistency |
| C-5 | `icicle-emu` (MIT/Apache) is git-only; `deny.toml` has `allow-git = []` | deny.toml | Not used now |
| C-6 | `oxc_parser` current release needs Rust 1.98 > MSRV 1.95 (D-30) | D-30 | Use `boa_parser`, or pin oxc ≤ 0.151 |
| C-7 | tree-sitter-powershell would add first-party-built C code | CLAUDE.md §2/§4 C rules | Hand-written tokenizer instead |
| C-8 | No network phase exists in the roadmap (brief §8 phases 0–12) | PROJECT_BRIEF §8 | Optional sub-phase after Phase 9 (P-HD-3) |
| C-9 | ML v2 "inner" features need a labelled corpus EMBER does not provide | RESEARCH §3, D-13 | Own corpus in the isolated VM, never committed |
| C-10 | Helper with dynamic CRT vs `.cargo/config.toml` static MSVC CRT | `.cargo/config.toml` | Helper lives in its own workspace with its own config [?] |
