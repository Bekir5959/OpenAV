# Phase 1.5 Plan — Static depth (HydraDragon addendum, D-50)

> Approved in D-50. Runs after Phase 6 and before Phase 6.5. Items come from
> `docs/PLAN_ADDENDUM_HYDRADRAGON.md` (H-1, H-2, H-5, H-6, H-8, H-9, H-10, H-11); ideas only, no
> code taken from that project. Same process as every phase: plan, implementation, independent
> audit on a different model, fixes, Windows CI acceptance, audit report.

**Status (2026-11-29):** WP A (H-9b overlay carving, H-9a trailing-padding removal) is
implemented — decisions D-55 (carving, report schema 2), D-56 (installer/SFX payloads), D-57
(padding removal, `Engine::scan_file`); tests `crates/av-scan/tests/overlay_carving.rs` (incl. the
300 MiB acceptance test) pass on Linux; fuzz target `overlay_carve`; threat model T-99–T-104. The
independent audit's findings (H-1..H-3, M-1..M-4, L-1..L-5, P-2, P-3) are fixed in D-58 (section
slack, certificate-table validation, exact object extents, quarantine of bloated files, fuzz
target `engine_carve`; threat model T-105, T-106). WP A is done: Windows CI passed on the
implementation and the fix commit (System32 calibration 0/0), report
`docs/audits/2026-11-29-phase1_5-wpA.md`.
**WP B** (H-10 identical objects scanned once, H-11 match byte ranges) is implemented —
decisions D-59 (per-scan duplicate cache: SHA-256 key, bounded, status inheritance, depth-aware
reuse, `duplicate_of`, `stats`), D-60 (`Evidence` on signals, caps, `file_offset`), D-61 (report
schema stays 2, additive); tests `crates/av-scan/tests/dedup_evidence.rs` (incl. the 1,000
identical members acceptance) and the schema test in `av-cli` pass on Linux; fuzz target
`engine_carve` extended with duplicate and evidence invariants; threat model T-107–T-110. Open
for WP B: independent audit done; its fixes (D-62: the cache changes no result — duplicates
charged to the budget, depth-aware reuse, derived gzip member names in the key, compact
`duplicate_of` + `duplicate_of_index`; fair evidence cap; printable labels; memory seam
counting) pass on Linux and on the Windows CI runner; the phase-end audit covers WP B (no separate
WP report).
**WP C** (H-2 reputation axis, H-5 signer lists; design `docs/PHASE1_5_DESIGN_CDE.md` §1, K-1,
K-2, §6) is implemented — decisions D-64 (`Reputation`/`ReputationBasis`, SHA-256 thumbprint of
the signer certificate DER as the only matching key, compiled-in `rules/signers/signers.toml`
shipped empty plus `--signers FILE`, decisive `SignerList` source only for an exact,
file-binding block-list hit, `SIG-VALID*` suppressed for `pua` / `revoked-malicious`,
`not_before` honoured only with an OS-verified timestamp, `TrustProvider` seam, clean-hash list
`--clean-hashdb`, `JobOutcome.reputation`), D-65 (report schema stays 2, CLI labels and
summary counts, synthetic Authenticode builder moved to `av-testkit`) and D-66 (design review:
a listed `pua` / `revoked-malicious` signer on any signature, bound or only claimed, cancels
`Known`, `SIG-SIGNER-TRUSTED` and `SIG-VALID*`, also against a clean-hash hit); tests
`crates/av-scan/tests/reputation_signers.rs`, `av-sig` `signers::tests` and the schema test in
`av-cli` pass on Linux; fuzz target `signer_list_parse` added and `sig_inspect` extended; threat
model T-111–T-115. Deviation from the brief: the pure-path binding rule and the fuzz invariant use
each signature's own digest result instead of the combined `digest_match` (stricter, D-65 (d)).
WP C passes on the Windows CI runner (System32 calibration 0/0); covered by the phase-end audit
(K-9).
**WP D part 1** (H-6 hash DB v2; design `docs/PHASE1_5_DESIGN_CDE.md` §2.1–§2.5, §2.7–§2.9, K-3,
K-5–K-7, §6.2, §6.4) is implemented — decisions D-72 (`AVHASHDB` v2 format, **no mmap**: heap
filter and fan-out table, positioned reads on a filter hit, deny-write handle on Windows, full
validation before use, read errors → `Partial`), D-73 (memory backend for the text format capped
at 1,000,000 entries, kind/slot check, `--hashdb` / `--clean-hashdb` auto-detection,
`av-cli hashdb build|verify|info|bench|synth`) and D-74 (`xorf` in the builder only with an
equivalence test; the 10 M acceptance as a blocking Linux CI step running `hashdb bench`);
tests `crates/av-scan/tests/hashdb_v2.rs` (incl. the 1 M round trip and one rejection test per
validation rule), `av-scan` `hashdb::tests`, `av-cli` `hashdb::tests`; fuzz target
`hashdb_v2_open`; threat model T-116–T-121. Deviations from the plan wording: no mmap (K-3,
§6.2) and a 192-byte header (D-72). Open for WP D part 1: the Windows CI run (the deny-write open
and the working-set measurement are type-checked on Linux only) and the first CI run of the 10 M
step. **WP D part 2** (H-1 cost-ordered stages and allow-only early exit) followed WP E (K-4)
and is implemented (below).
**WP E** (H-8 TLSH fuzzy hashing and icon pHash; design `docs/PHASE1_5_DESIGN_CDE.md` §3, K-8,
§6.5) is implemented — decisions D-75 (`tlsh2` 1.1.0, TLSH of whole PE/MZ objects of 256 B – 32 MiB,
`SignalSource::Fuzzy` cap 40 not decisive, `FUZZY-TLSH-NEAR` / `-FAR` for the best match, family
list `rules/fuzzy/families.toml` shipped empty plus `--fuzzy-families`), D-76 (bounded resource
walker, main icon = first `RT_GROUP_ICON`, unusable icons are not `Partial`), D-77 (own DIB/PNG
decoders, deterministic integer pHash), D-78 (hash-only reference set `rules/icons/reference.toml`
shipped empty plus `--icon-references`, `PE-ICON-MASQUERADE` Pe 60/25 T1036.008 for non-DLL
images, `av-cli icon-hash`) and D-79 (two separate last stages `stage_fuzzy` / `stage_icon` ready
to be skipped by H-1, dedup carries `tlsh` / `icon_phash`, report schema stays 2, calibration
prints every hit); tests `crates/av-scan/tests/fuzzy_icon.rs` and unit tests pass on Linux; fuzz
targets `pe_icon_extract`, `icon_decode`, `fuzzy_lists_parse`, `tlsh_digest`; threat model
T-122–T-128. Deviations from the brief: box-coverage reduction in both directions instead of
bilinear upscaling and an unnormalized DCT (D-77), an optional `added` field in the family list
(D-75). Open for WP E: the Windows CI run (System32 calibration must stay 0/0); covered by the
phase-end audit (K-9).
**WP D part 2** (H-1 cost-ordered stages and allow-only early exit; design
`docs/PHASE1_5_DESIGN_CDE.md` §2.6–§2.8, K-4, §6.3) is implemented — decisions D-84 (`Stage`
order with hash … container never skippable and `fuzzy` / `icon` skippable, `ml` / `emulation`
reserved; allow sources `clean_hash` / `trusted_signer`; one gate per whole PE/MZ object after
the container walk; stricter than the brief: no Malicious/Suspicious signal at all and children
also complete; `skipped_stages` recorded only where the stages would have run), D-85 (duplicate
cache decides the skip per copy in both directions, `dedup_rescans`), D-86 (engine definitions
fingerprint; `av_rt::ScanTarget::definitions` in the verdict-cache stamp, so outcomes are
rescanned after any rule, database, signer, family or icon list change) and D-87 (report schema
stays 2, CLI label, calibration with and without allow lists requiring identical verdicts); tests
`crates/av-scan/tests/early_exit.rs`, `av-rt` cache and pipeline tests, the schema test in
`av-cli`; fuzz target `engine_carve` extended with a clean-hash list; threat model T-135–T-139.
Open for WP D part 2: the Windows CI run (System32 calibration with and without allow lists).
**Phase 1.5 implementation is complete** (WP A–E); open: the Windows CI run of WP D (both parts),
WP E and the RAR worker separation (D-80..D-83, `docs/RAR_WORKER_PLAN.md`, landed during this
phase), then the one phase-end independent audit (K-9) covering all work packages.

## 1. Scope (work packages, in order)

| WP | Item | What | Crate |
|---|---|---|---|
| A | H-9b | **Overlay carving**: data after the last section (excluding the certificate table) is scanned as a child object; embedded PE/archive magics in the overlay become child objects (`<overlay:0x…>`); known signed SFX stubs (7-Zip, WinRAR, Inno, NSIS) produce no signal but their payload is still scanned | `av-scan::pe`, `engine` |
| A | H-9a | **Trailing-padding trim**: a PE ending in > N MiB of one repeated byte is rescanned without the padding (`<trimmed>` child, status records the trim), signal `PE-BLOAT` (low score) | `av-scan::pe`, `engine` |
| B | H-10 | **Identical archive members scanned once**: per-top-level cache keyed by member SHA-256; duplicates reference the first report (`duplicate_of`), bounded | `av-scan::engine` |
| B | H-11 | **Match byte ranges**: YARA signals carry bounded `evidence {offset, length, pattern_id}` (never the bytes); PE heuristics carry section/overlay offsets; report schema version bump | `av-core`, `av-scan::yara`, `av-cli` |
| C | H-2 | **Reputation axis**: `Reputation { Known, Unknown }` next to `Verdict` and `ScanStatus` (D-21 pattern); Unknown = no allow-list hit, no valid signature; never an alarm, only an input for prioritisation (real-time queue, emulation selection) | `av-core`, `av-scan`, `av-cli` |
| C | H-5 | **Signer lists**: bundled list format (subject, issuer, serial, thumbprint, category `trusted / pua / revoked-malicious`); malicious thumbprint → `SIG-SIGNER-BLOCKLIST` (decisive only on exact thumbprint), PUA → Suspicious, trusted → allow source for H-1 only | `av-sig`, data file |
| D | H-6 | **Hash DB v2**: sorted 32-byte records + BinaryFuse16 front filter (`xorf`, MIT), built offline, mmap'd read-only; old text format still accepted (converted on load) | `av-scan::hashdb` |
| D | H-1 | **Cost-ordered stages with allow-only early exit**: hash/YARA always run; an allow source (clean-hash list, trusted signer) may skip only expensive stages (later ML/emulation, deep recursion) and only with zero harmful score so far; skipped stages recorded | `av-scan::engine` |
| E | H-8 | **TLSH** fuzzy hash (`tlsh2`, Apache-2.0/BSD-3) against a signed family list → Suspicious by distance band (never decisive); **icon pHash** for EXEs with document-like icons (`PE-ICON-MASQUERADE`), own small DCT, no `image` crate | `av-scan::fuzzy`, `pe` |

## 2. Design rules

- Every new parser (overlay carving, icon extraction, hash DB v2 index, signer list) is bounded
  (`av_core::Budget`), `clippy::indexing_slicing`-clean and gets a fuzz target.
- No new signal may reach Malicious alone except exact hash/thumbprint matches (decisive
  sources stay Hash/Yara + exact signer block-list).
- Report changes are additive and versioned (`SCHEMA_VERSION`); the CLI's exit codes do not change.
- System32 calibration (D-22/D-45) must stay at 0 Malicious / 0 Suspicious after every WP.

## 3. Threat-model questions (to be written into THREAT_MODEL.md per WP)

Evasion: pseudo-random padding instead of zeros; payload split across overlay chunks; re-signing
with a fresh certificate; TLSH-aware padding. Weaponization: poisoned allow-lists or signer lists
(signed updates in Phase 9); crafted overlays/icons attacking the parsers (fuzzing, worker).
Failure: legitimate installers with large overlays (SFX allow-list), document-like icons in real
tools (Suspicious only), mmap'd DB changed underneath (verify before mapping, write-deny sharing).
Blind spots: encrypted overlays (Phase 6.5 emulation), catalog-signed files without an embedded
signer.

## 4. Tests and acceptance

- WP A: EICAR appended to a minimal PE overlay → detected at `x.exe / <overlay:0x…>`; a 300 MiB
  zero-padded PE → trimmed and detected within budget; signed SFX fixture → no signal, payload
  still scanned.
- WP B: zip with 1,000 identical members → one YARA scan (counter), duplicates listed; EICAR
  report shows offset 0 / length 68.
- WP C: unsigned clean file → Clean + Unknown; signed clean → Clean + Known; block-listed test
  signer → Malicious.
- WP D: 10 M synthetic hashes: lookup ≤ 2 µs median, RSS < 64 MB, zero false matches; allow-listed
  clean file skips expensive stages, EICAR in an allow-listed signed file is still Malicious.
- WP E: TLSH of a fixture and its 1-byte variant within the threshold; EXE fixture with a PDF-like
  icon → `PE-ICON-MASQUERADE`.
- Acceptance: all of the above, System32 calibration unchanged, Windows CI green.
