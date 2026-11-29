# Phase 1.5 design brief — WP C, D, E

> Research and design input for `docs/PHASE1_5_PLAN.md` WP C–E, produced by a read-only review
> on a different model than the implementers (2026-11-29). The project decisions on its open
> questions are in §6 and take precedence over the text above them. Crate facts come from the crates.io API and from reading the published sources of `xorf` 0.13.0 and `tlsh2` 1.1.0 (downloaded to the scratchpad, not built). Anything I could not confirm is marked **[?]**.

## 0. Conflicts with the plan or existing decisions (need a D-entry before coding)

| # | Conflict | Recommendation |
|---|---|---|
| K-1 | `decide()` is decisive **per source** (`Policy::decisive_sources`), not per signal id. "`SIG-SIGNER-BLOCKLIST` decisive only on exact thumbprint" cannot be expressed with `SignalSource::Signature`. | Add `SignalSource::SignerList` (serde `signer_list`) and put it in `decisive_sources`. Only the exact-thumbprint block-list signal ever uses it. PUA and all other `SIG-*` stay on `Signature` (cap 60, not decisive). Alternative: `Policy::decisive_ids`, which is more invasive because `Policy` is `deny_unknown_fields`. |
| K-2 | A PUA signer with a valid OS signature also gets `SIG-VALID` (Benign −10), so 40 − 10 = 30 → Clean, contradicting "PUA → Suspicious". | When the signer is on the `pua` or `revoked-malicious` list, do not emit `SIG-VALID` / `SIG-VALID-MICROSOFT` for it. |
| K-3 | Plan: hash DB v2 "mmap'd read-only". `memmap2` constructors are `unsafe` (UB if the file changes underneath), and Linux has no protection. | **No mmap.** Keep the filter and fan-out table on the heap (~23 MB at 10 M) and use positioned reads for the rare filter hit. This meets all acceptance targets with zero new `unsafe`. Deviates from the plan wording. |
| K-4 | H-1 skips "expensive stages (later ML/emulation, deep recursion)", but none of those stages exists today. The WP D acceptance "allow-listed clean file skips expensive stages" has nothing to skip until WP E. | Implement in the order C → D/H-6 → E → D/H-1, so TLSH and icon are the first skippable stages. Do **not** make carving or the container walk skippable in Phase 1.5 (see §2.6). |
| K-5 | There is no clean-hash list: `HashDb` is malicious-only. H-1 and H-2 need one. | Give the v2 header a `kind` field (malicious / clean). The engine holds `hashdb` plus `Option<clean_db>`; CLI gets `--clean-hashdb FILE`. |
| K-6 | The text format carries per-entry names; plain 32-byte records lose them. | Optional label section in v2 (see §2.2). |
| K-7 | `xorf`'s zero-copy reader (`BinaryFuse16Ref::from_dma`) panics on hostile input. It uses `assert!`, `unwrap` and unchecked indexing, and its `h0 + segment_length` add would panic under our `overflow-checks = true`. | Use `xorf` only in the **builder**. Write our own ~30-line bounds-checked query, pinned to xorf by an equivalence test. |
| K-8 | Plan says TLSH "against a signed family list"; signing arrives in Phase 9. | Lists are compiled in (`include_str!`, as AMSI rules are in D-49) until Phase 9. |
| K-9 | CLAUDE.md now says WPs C–E get no separate audits; the phase-end audit covers them. D-50 and the plan header still read per-sub-phase. | Follow CLAUDE.md; no action beyond noting it in the plan status. |

All new report fields are additive, so `SCHEMA_VERSION` stays 2 (D-61 reasoning) and exit codes are unchanged.

---

## 1. WP C — Reputation axis (H-2) and signer lists (H-5)

### 1.1 What exists today
- `av-sig::pure`: `SigInfo { present, digest_alg, digest_match, signers: Vec<SignerMeta{subject, issuer, serial_hex}>, parse_error }`. There is no thumbprint and no signature-value or chain verification; the subject is found by matching issuer + serial in the CMS certificate set.
- `av-sig::windows`: `TrustResult::Signed { signer: Option<String> (simple display name), catalog, microsoft_root }`. `signer_details()` already reaches `CRYPT_PROVIDER_CERT.pCert` (a `CERT_CONTEXT`), but only on status 0.
- WinVerifyTrust runs with no revocation check, so a block list is the only handling of revoked or stolen certificates.
- `os_trust` runs only for top-level files with a handle, and only on Windows. Archive members and carved children never have OS trust.
- `av-testkit::pe_signed` produces a *fake* DER blob that is not parseable CMS. The real synthetic Authenticode builder is `av-sig/src/testpe.rs`, which is `#[cfg(test)]`-private.

### 1.2 Data types
**av-core** (`reputation.rs`, re-exported):
```rust
#[serde(rename_all = "snake_case")] pub enum Reputation { Known, Unknown }   // no Default (fail towards Unknown explicitly)
#[serde(rename_all = "snake_case")] pub enum ReputationBasis { CleanHash, OsSignature, TrustedSigner }
```
- `Known` iff (a) the whole-object SHA-256 is in the clean DB (`hashed_bytes == None`), or (b) `OsTrust::Signed` and the signer is not in category `pua` / `revoked-malicious`. A trusted-list hit is a subset of (b), with basis `TrustedSigner`.
- Everything else is `Unknown`, including pure-only "signature present", `OsTrust::Error`, and every child without a clean-hash hit.
- It is independent of the verdict: a signed file with EICAR is Malicious + Known.
- `decide()` is untouched and no signal is emitted for reputation (T-HD-10).

**av-scan** `ObjectReport`: add `reputation: Reputation` and `reputation_basis: Option<ReputationBasis>` (skipped when `None`). Each object carries its own value; it is not folded from children. A duplicate (D-59) recomputes reputation itself, because the clean-hash check is an identity check like the malicious hash lookup.

**av-cli**: human label `clean (unknown)` / `clean (known: os_signature)`; summary counts `known` / `unknown`; JSON additive.

**av-rt** (minimal now): `JobOutcome.reputation: Option<Reputation>`, stored in the verdict cache and passed to the embedder. Queue priorities stay as they are, since reputation is only known after a scan. Later uses: selecting Unknown executables for emulation/ML (6.5/7), rescan order after rule or list updates, and shorter cache TTL for Unknown.

### 1.3 Signer identity
- **Thumbprint = SHA-256 of the leaf (signer) certificate DER.** It is the only field used for matching (T-35 rules out SHA-1 for verdicts).
- `sha1` is an optional documentation field in the list, since it is what the Windows UI calls the thumbprint. It is never matched.
- Subject, issuer and serial are documentation only. Windows name formatting and RFC 4514 strings differ, and `CERT_INFO.SerialNumber` is little-endian (reverse it for display).

Changes in `av-sig`:
- `SignerMeta` gains `cert_sha256: Option<String>`; `None` when the signer certificate is not in the CMS set. Hash the certificate's **original TLV bytes** (slice by DER header), not a re-encoding.
- `OsTrust::Signed` and `TrustResult::Signed` gain `thumbprint_sha256: Option<String>` (`#[serde(default)]`). Compute with `sha2` over `pCert->pbCertEncoded[..cbCertEncoded]`: null check, `cbStruct` check as already done, cap 64 KiB.
- Also try to read the signer certificate for `Invalid` results (`CERT_E_REVOKED`, `CERT_E_EXPIRED`, `TRUST_E_EXPLICIT_DISTRUST`) when state data exists: `Invalid { hresult, thumbprint_sha256: Option<String> }`. Otherwise fall back to the pure path's thumbprint.
- Catalog signatures yield the catalog signer's thumbprint. That is fine for `trusted` and acceptable for the block list.

### 1.4 Signer list
- **Location:** `rules/signers/signers.toml`, compiled in with `include_str!`. Optional `--signers FILE` adds entries. Schema goes in `docs/RULES.md` §4.
```toml
schema = 1
[[signer]]
id = "SL-0001"
category = "trusted"            # trusted | pua | revoked-malicious
sha256 = "<64 hex>"             # leaf certificate DER; the only matching key
sha1 = "<40 hex>"               # optional, informational
subject = "CN=…"; issuer = "CN=…"; serial = "<hex>"
reason = "…"; reference = "https://…"; added = "2026-11-29"
```
- **Parser** `av_sig::SignerList::parse(&str)`:
  - input ≤ 1 MiB; ≤ 10,000 entries;
  - `deny_unknown_fields`; strings ≤ 256 chars with no control characters;
  - `id` unique; **duplicate `sha256` rejected**, including across categories;
  - `reason` mandatory for `pua` / `revoked-malicious`;
  - whole file rejected on the first error, as `HashDb::parse` does.
- Lookup: sorted `Vec<([u8;32], idx)>` with binary search.
- The bundled list starts with `trusted` entries only (thumbprints collected on the Windows CI runner) and empty `pua` / `revoked-malicious`. Tests use their own lists; no test certificate goes into the shipped list.

### 1.5 Signals
New function `av_sig::signer_signals(info, trust, list) -> SignerOutcome { signals, trusted: bool }`. `to_signals` gets a flag or list parameter to drop the Benign signal per K-2.

| Id | Source | Direction / conf / score | Condition |
|---|---|---|---|
| `SIG-SIGNER-BLOCKLIST` | `SignerList` (decisive) | Malicious / 100 / 100, T1553.002 | Exact SHA-256 thumbprint in `revoked-malicious` **and** the signature binds the file: the OS result carries that certificate (Signed or Invalid), or pure `digest_match == Some(true)` with the certificate being the SignerInfo's certificate. |
| `SIG-SIGNER-BLOCKLIST-CLAIMED` | `Signature` | Suspicious / 70 / 40 | Block-listed thumbprint, but the digest mismatches or was not checked. Together with `SIG-HASH-MISMATCH` it is capped at 60 → Suspicious. |
| `SIG-SIGNER-PUA` | `Signature` | Suspicious / 80 / 40 | Thumbprint in `pua`, same binding rule; Benign `SIG-VALID*` suppressed. |
| `SIG-SIGNER-TRUSTED` | `Signature` | Info / 0 | **Only** with `OsTrust::Signed` and an exact thumbprint in `trusted`. Never from the pure path, because an unverified signature can be forged. It is the H-1 allow source and has no score effect (P-HD-6; existing −10/−30 unchanged). |

- Block and PUA checks cover every `SigInfo.signers` entry (≤ 16). Trusted applies to the OS primary signer only.
- The pure-path block-list hit is decisive without chain verification. The only abuse is an attacker getting their *own* file detected, which is harmless.
- Extend `heuristic_sources_cannot_convict_alone` to include `Signature`.

### 1.6 Engine wiring
- `EngineConfig.signers: SignerList`.
- `check_signature` calls `signer_signals` and stores `trusted_signer: bool` and the OS trust state on `Node` for the reputation and the H-1 gate.
- **Test seam:** `trait TrustProvider: Send + Sync { fn verify(&self, file: &File) -> Result<Option<OsTrust>, String>; }`, default = today's `os_trust`, settable with `Engine::with_trust_provider`. This lets Linux tests inject `OsTrust::Signed { thumbprint… }`. `av-cli` never sets it.

### 1.7 Tests (plan §4)
- Move the synthetic Authenticode builder from `av-sig/src/testpe.rs` into `av-testkit`, e.g. `pe_authenticode(SignerSpec) -> (Vec<u8>, [u8;32] thumbprint)`.
  - New test-only deps: `authenticode`, `cms`, `der`, `x509-cert`, `spki`, `const-oid`, `sha2` 0.10.
  - `av-testkit` must not depend on `av-sig`; `av-sig` dev-depends on `av-testkit`.
- Unsigned clean text and unsigned PE → Clean + Unknown (Linux).
- Signed clean → Clean + Known: Linux via injected provider; Windows via a real System32 file (`#[cfg(windows)]`, alongside the existing notepad test).
- Synthetic signed PE whose thumbprint is in a test list as `revoked-malicious` → Malicious with reasons `[SIG-SIGNER-BLOCKLIST]` (Linux, pure path).
- Same PE with one byte flipped → Suspicious (`…-CLAIMED` + mismatch), not Malicious.
- PUA + valid signature → Suspicious, no `SIG-VALID`.
- Trusted list entry + pure-only signature → **no** `SIG-SIGNER-TRUSTED`, reputation Unknown.
- Same subject/issuer/serial with a different key (different thumbprint) → no hit.
- Parser: duplicates, unknown keys, oversize, bad hex.
- `av-core`: a `SignerList` Malicious signal is decisive; a `Signature` Malicious signal at confidence 100 is not.
- CLI JSON schema test for `reputation`; exit codes unchanged.

### 1.8 Fuzz
- New `signer_list_parse`: no panic; on `Ok`, every entry is found by its sha256 and caps hold.
- Extend `sig_inspect`:
  - `cert_sha256` is 64 hex or `None`;
  - `signer_signals(info, None, list)` never yields `SIG-SIGNER-TRUSTED`;
  - it never yields Malicious unless the thumbprint is in the fuzz list **and** `digest_match == Some(true)`.

### 1.9 Calibration and threat model
- **System32 (D-45):**
  - Reputation and `trusted` never change a verdict.
  - Empty `pua` / `revoked-malicious` lists mean zero risk now; any later entry must be run against the calibration first.
  - Make the calibration test print every signer-list hit and the Known/Unknown histogram.
- **4Q (T-111…):**
  - *Bypass:* re-signing with a fresh certificate; unsigned droppers (Unknown is not an alarm).
  - *Weaponize:* list poisoning (compiled in now, signed in Phase 9); a forged "trusted" claim via an unverified signature (trusted needs OS verification); a planted block-listed certificate on one's own file only.
  - *Failure:* legitimate old software signed with a later-stolen certificate becomes Malicious. Entries therefore need `reason` and `reference`; an optional `not_before` signing-time bound is an open question.
  - *Blind spot:* Linux has no OS trust, so Known comes from clean-hash only; catalog-signed files expose the catalog signer rather than a per-file one; counter-signers and nested signatures are not listed.

---

## 2. WP D — Hash DB v2 (H-6) and early exit (H-1)

### 2.1 Dependency verdicts

| Crate | Facts | Verdict |
|---|---|---|
| `xorf` 0.13.0 | MIT; released 2026-08-21 (0.12 in 2025-08); 8.1 M downloads; edition 2021, no `rust-version`; `no_std` + alloc. | **Use, builder only:** `xorf = { version = "=0.13.0", default-features = false, features = ["binary-fuse"] }`. |
| — dependencies | With that feature set the only dependency is `libm` (already in `Cargo.lock` at 0.2.16). `rand` is dropped. | No new transitive crates. |
| — determinism | Without `uniform-random` construction is deterministic (seed chain starts at 1, unused slots zero). | Reproducible DB builds. |
| — unsafe | 4 `unsafe` blocks, all in the DMA (zero-copy) casts, which we do not call. | Acceptable. |
| — size / FP | BinaryFuse16 is ≈ 18 bits per key, FP ≈ 2⁻¹⁶ (crate docs) → ≈ 22.6 MB at 10 M keys. Keys are `u64`. | Fits the 64 MB target. |
| — construction | Fails or loops on duplicate keys. Build time and scratch memory at 10 M (est. 1–3 s, ~250 MB) are **[?]**; measure. | De-duplicate keys before building. |
| `memmap2` 0.9.12 | MIT OR Apache-2.0, MSRV 1.65, already in the tree via `yara-x`. All file-backed constructors are `unsafe`; docs: UB "if the underlying file is subsequently modified, in or out of process". | **Do not use** (K-3). |
| `qfilter` 0.3.1 | MIT; a mutable quotient filter. | Not needed; the set is immutable and it is larger per key. |
| `fst` 0.4.7 | Unlicense/MIT; last release 2021. Built for sorted strings with shared structure; random digests do not compress. | Reject. |
| `fastbloom` 0.17.0 | MIT/Apache; ~12 MB at 1 % FP. | Reject: 650× more record reads than BinaryFuse16. |
| Sorted array only | Every miss needs a record read: ≥ 1 syscall, or page touches that grow RSS towards 320 MB under mmap. | The front filter is justified. |

If mmap were insisted on, Windows-specific notes (from my knowledge of Win32, not re-verified this session):
- Open with `share_mode(FILE_SHARE_READ)` to deny writers, and keep the handle open for the life of the map.
- A mapped section blocks truncation and deletion (`ERROR_USER_MAPPED_FILE`).

No change to `deny.toml` is needed. Both toolchains (MSRV 1.95, 1.97.0) are fine by inspection; run `cargo +1.95 check` to confirm.

### 2.2 On-disk format `AVHASHDB` v2
Little-endian, sections 8-byte aligned, in this fixed order with no gaps except zero padding.

Header (fixed 160 bytes):

| Field | Notes |
|---|---|
| `magic[8] = "AVHASHDB"`, `version u32 = 2`, `header_len u32` | |
| `kind u32` | 1 malicious, 2 clean |
| `flags u32` | bit 0 labels, bit 1 signature present |
| `db_version u64`, `created_unix u64` | monotonic; anti-rollback in Phase 9 |
| `record_count u64`, `record_size u32 = 32`, `filter_kind u32` | 1 = BinaryFuse16 over `u64::from_le_bytes(digest[0..8])`; 0 = none (allowed only for ≤ 65,536 records) |
| `seed u64`, `segment_length u32`, `segment_length_mask u32`, `segment_count_length u32`, `fingerprint_count u32` | filter descriptor |
| offset + length (u64 each) for fan-out, filter, records, labels, signature | |
| `body_sha256[32]` | SHA-256 of bytes `[header_len, signature_off)` |

Sections:
1. **Fan-out:** 65,537 × `u32`. `fanout[p]` = index of the first record whose first two bytes (big-endian) ≥ p; `fanout[65536] = record_count`.
2. **Filter:** `fingerprint_count` × `u16`.
3. **Records:** `record_count` × 32 bytes, strictly ascending and unique.
4. **Labels (optional):** `record_count` × `u16` label id (0 = none), then a string table of ≤ 65,535 labels, each ≤ 64 bytes UTF-8 with `u8` length prefixes. Read only on a hit; +20 MB on disk at 10 M.
5. **Signature slot:** `key_id[8]` + Ed25519 `sig[64]` over the header. All zero and flag bit 1 clear until Phase 9. The header contains `body_sha256`, so signing the header signs the whole file.

Caps: `record_count ≤ 100,000,000`; file size must equal the computed end exactly (no trailing bytes).

### 2.3 Validation before use
Implement `HashDbV2::open` over a `trait ReadAt` (`File` via `read_exact_at` / `seek_read`; `&[u8]` for tests and fuzzing). Use checked arithmetic and `get` everywhere.

1. Open with `av_fs::open_file_no_follow`. On Windows use share mode `FILE_SHARE_READ` only (deny write/delete) and keep the handle for the life of the DB. The file must be a regular file.
2. Header: magic, version, `header_len`, `record_size`, `kind`, known flags only; section order, bounds, alignment, exact file length.
3. Filter descriptor invariants. These make the three probe indexes provably in range:
   - `segment_length` is a power of two ≤ 2¹⁸;
   - `mask == segment_length − 1`;
   - `segment_count_length % segment_length == 0`;
   - `segment_count_length + 2·segment_length == fingerprint_count`.
4. One streaming pass over the body (1 MiB buffer) that computes SHA-256 and compares it with `body_sha256`, and checks:
   - the fan-out is monotone with `fanout[0] == 0` and `fanout[65536] == count`;
   - records are strictly ascending;
   - each record's 2-byte prefix agrees with its fan-out bucket;
   - **each record passes the filter** (no false negatives). This matters because the hash is unsigned until Phase 9, so structure, not the hash, is what protects against a hostile file.
5. Label section: ids are below the table size; strings are valid UTF-8 without control characters.
6. Any failure rejects the whole DB and aborts engine construction (the current behaviour for a malformed text DB). Never continue with a partial DB.

Cost at 10 M is about 1–2 s once per process **[?]**; measure on an x86-64-v1 host without SHA-NI.

### 2.4 Lookup
`HashDb` becomes `enum Backend { Memory { records: Vec<[u8;32]>, names: Vec<String> }, File(HashDbV2) }`.
- **Memory backend:** used for the text format ("converted on load": parsed, sorted, de-duplicated; binary search; names kept; no temp file). Text loading is capped at 1,000,000 entries with a hint to run `hashdb build`.
- **File backend:**
  - The filter (`Vec<u16>`) and fan-out (`Vec<u32>`) live on the heap.
  - Query: `mix64(key + seed)`, fingerprint `(h ^ h>>32) as u16`, three indexes with `wrapping_add` and `get`.
  - On a filter positive: `fanout[prefix]..fanout[prefix+1]`. Read the bucket with one positioned read when ≤ 128 records (the average bucket at 10 M is 153 records, ~4.9 KiB; allow up to 16 KiB on the stack/heap). Otherwise binary-search with positioned reads.
  - Compare all 32 bytes.
- **API:** `check(&digest) -> Lookup { Hit(Signal), Miss, Error(String) }`. An I/O error on the hit path makes the object `Partial` ("hash database read failed"), never a silent miss.
- The signal is unchanged: `HASH-SHA256`, source `Hash`, Malicious 100/100, with the label in the reason.
- Clean DB: `contains(&digest) -> Result<bool, String>`; it never produces a signal.
- Zero false matches by construction, since the full digest is compared.
- Equivalence test: our query equals `xorf::BinaryFuse16::contains` for 1 M members and 1 M random non-members.

### 2.5 Converter / CLI
`av-cli hashdb build --kind malicious|clean --out FILE [--db-version N] IN.txt…`, plus `verify FILE`, `info FILE`, `bench FILE`.
- Build: streaming line parse (line ≤ 4 KiB, same grammar as today, whole input rejected on the first bad line) → `Vec<[u8;32]>` → `sort_unstable` + `dedup` → label ids → de-duplicated `u64` keys → `BinaryFuse16::try_from_iterator`.
- Write to a temp file in the target directory, fsync, rename, then run the full `open` validation on the result.
- Peak memory at 10 M is about 650 MB (offline tool).
- `--hashdb FILE` auto-detects by magic (v2, else text).

### 2.6 H-1 — cost-ordered stages and allow-only early exit
**Stage model** (`engine::Stage`, in this fixed order):

| Stage | Cost | Skippable |
|---|---|---|
| `Hash`, `FileType`, `Names` | cheap | never |
| `Yara` | medium | never |
| `Pe`, `Signature` | cheap–medium | never |
| `Carve`, `Container` | expensive | **never in Phase 1.5** |
| `Fuzzy` (TLSH), `Icon` (WP E) | medium | yes |
| `Ml` (Phase 7), `Emulation` (6.5) | expensive | yes |

**Allow sources**
- `CleanHash`: the whole-object digest is in the clean DB and `hashed_bytes == None`. Applies to any object, including children.
- `TrustedSigner`: `OsTrust::Signed` + `SIG-SIGNER-TRUSTED`. Top-level files on Windows only in practice.

**Gate.** Evaluated once, after `Container` and before the first skippable stage. All of these must hold:
1. an allow source is present;
2. the sum of the scores of all Malicious/Suspicious-direction signals on the object so far is 0 (before caps and benign reduction);
3. the status so far is `Complete`;
4. every child's verdict is Clean.

When the gate passes, skip every remaining skippable stage and record `ObjectReport.skipped_stages: Vec<{stage, allow: clean_hash|trusted_signer}>` (omitted when empty). It never changes the status, never removes a signal and never emits a Benign signal. Both sources skip the same set.

**Why carving and the container walk are not skippable now**
- A trusted signature does not make appended or cert-table data safe (D-58 / CVE-2013-3900 style), and trusted vendors' signed installers can bundle third-party payloads.
- A clean hash is exact, but the list is unsigned until Phase 9.
- Revisit `CleanHash` → skip `Container` after Phase 9.

**Interaction with WP B dedup (D-59)**
- The gate depends on identity signals (hash, names), which are per copy. A cached result with non-empty `skipped_stages` may be reused only when the duplicate's own identity signals have zero harmful score; otherwise rescan and count it in `dedup_rescans`. Store `skipped_stages` in `CachedResult`.
- `TrustedSigner` never reaches children (no origin), so cached content results stay origin-independent.
- The malicious and clean lookups stay identity checks run per copy.

**Interaction with WP A carving**
- An allow never propagates from parent to child; each carved or `<trimmed>` child is gated on its own digest.
- A prefix scan (`hashed_bytes` set) is never allow-listed.
- A digest in both DBs has harmful score > 0, so there is no skip.

**av-rt.** The verdict cache key must include the rule-pack and list versions, so that an entry made with skipped stages is rescanned after a rule, clean-list or signer-list update (addendum 4Q "F"). Check `cache.rs`; I did not read it in detail.

### 2.7 Tests (plan §4)
- Builder/loader round trip at 1 M synthetic digests (normal test): every member hits, 1 M non-members miss, zero false matches, filter FP count reported.
- Rejection tests, one per validation rule: flipped body byte; unsorted records; duplicate record; wrong fan-out; descriptor violating each invariant; filter false negative; trailing bytes; truncated file; wrong kind passed to the wrong slot.
- Text → memory conversion keeps names; the existing `hashdb` tests are unchanged.
- **10 M acceptance** (median ≤ 2 µs, RSS < 64 MB, zero false matches):
  - Measured in a fresh process (`av-cli hashdb bench`): 1 M lookups, 99 % misses and 1 % hits.
  - Median from per-lookup `Instant` deltas, or batches of 16.
  - RSS from `/proc/self/status` `VmRSS` on Linux and `GetProcessMemoryInfo` peak working set on Windows.
  - Needs a release build and ~400 MB of temp disk. Proposal: an `#[ignore = "needs a release build and 400 MB of disk"]` test run as a **blocking** CI step (`cargo test -p av-cli --release … -- --ignored`), following the existing acceptance-step pattern. This needs explicit sign-off because of the test-integrity rule on `#[ignore]`.
- H-1:
  - EICAR inside a file that is clean-listed, or signed by a trusted signer via the injected provider → still Malicious with no skipped stages.
  - Clean allow-listed file → `skipped_stages = [fuzzy, icon]`.
  - Allow-listed file with a `NAME-*` signal → nothing skipped.
  - Partial status → nothing skipped.
  - Duplicate with a harmful name of a cached skipped result → rescanned.

### 2.8 Fuzz
- New `hashdb_v2_open` over arbitrary bytes via `ReadAt for &[u8]`: no panic; on `Ok`, lookups of arbitrary digests and of every stored record agree with a linear scan.
- Keep `hashdb_parse`.
- Extend `engine_carve` with a small clean DB and assert:
  - `skipped_stages` is non-empty ⇒ an allow source is present, zero harmful score, `Complete`;
  - a Malicious input never has skipped stages.

### 2.9 Calibration and threat model
- **System32:** DB v2 cannot change verdicts except through a bad DB. The clean DB and the gate skip nothing that produces signals today. Once WP E exists, run the calibration with and without the allow lists and require identical verdicts.
- **4Q:**
  - *Bypass:* none through the filter (exact check); stolen-but-trusted certificate skips only Fuzzy/Icon/ML/Emulation.
  - *Weaponize:* a crafted DB to panic or exhaust the loader (validation, caps, fuzz); a clean-list entry for malware (unsigned list until Phase 9; hash and YARA still run); adversarial keys making construction fail (offline builder only).
  - *Failure:* DB changed underneath (deny-write handle on Windows; on Linux file permissions only, a documented residual; no UB without mmap; read errors → `Partial`); load time on every CLI start.
  - *Blind spot:* a skipped stage hides a later-added ML or fuzzy rule until rescan.

---

## 3. WP E — TLSH and icon pHash (H-8)

### 3.1 `tlsh2` verdict
- Version 1.1.0 (2025-10-12; 1.0.0 was declared "mature"); licence `Apache-2.0 OR BSD-3-Clause`, confirmed in the manifest and LICENSE.
- Ships `NOTICE.txt` (Trend Micro attribution), which must be reproduced in `THIRD_PARTY.md` / the distributed licence bundle.
- Zero dependencies, `#![no_std]`, `#![deny(unsafe_code)]`, ~660 lines, edition 2021, no declared MSRV, 262 k downloads. Repository: vthib/tlsh.
- **Use:** `tlsh2 = { version = "1.1.0", features = ["diff"] }`. The `fast` feature (64 KiB table) is optional.
- API: `TlshDefaultBuilder::build_from(&[u8]) -> Option<Tlsh128_1>` (128 buckets, 1-byte checksum, the standard `T1` + 70 hex form); `.hash() -> [u8; 72]`; `.diff(&other, len_diff: bool) -> i32`; `FromStr` for parsing digests.
- `build()` returns `None` under 50 bytes or when too few buckets are non-zero (low variance).
- Alternative: `tlsh-fixed` 0.2.0 (BSD-3 OR Apache-2.0, 2026-07). No reason to prefer it. ssdeep stays excluded (P-HD-10).
- **Thresholds:** upstream publishes no single threshold; its README points to Table II of the TLSH paper for FP/detection per threshold, and I could not retrieve that table **[?]**. Secondary sources: "< 30 high similarity, 30–100 some similarity, > 100 considerably different" (Target tech blog), and 100 as the commonly advised upper bound.

### 3.2 TLSH design (`av-scan::fuzzy`)
- Computed for `Pe` / `Mz` objects with 256 bytes ≤ size ≤ 32 MiB. 256 follows upstream's "conservative" minimum; larger objects are not hashed (O(n) cost).
- `ObjectReport.tlsh: Option<String>` (additive), useful for building lists.
- Family list `rules/fuzzy/families.toml`, compiled in. Entries: `{ id "F-0001", family, tlsh "T1…", max_distance (≤ 70, default 30), reference, false_positives }`. Caps: ≤ 10,000 entries, 1 MiB; unknown keys rejected; digests parsed with `tlsh2` `FromStr`.
- Matching is a linear scan (about 1–2 ms per file at 10 k entries **[?]**); an index is out of scope.
- New `SignalSource::Fuzzy` with policy cap **40**, not decisive:

| Id | Band (`diff` with length) | Direction / conf / score |
|---|---|---|
| `FUZZY-TLSH-NEAR` | ≤ min(30, entry `max_distance`) | Suspicious / 70 / 40 (Suspicious alone, never Malicious) |
| `FUZZY-TLSH-FAR` | 31 … min(70, entry `max_distance`) | Suspicious / 40 / 20 (corroboration only) |

- One signal per object, for the best match; the reason names the family and distance. ATT&CK: none specific (variant detection).
- The bundled list ships **empty**: no family digests are available without samples, and none may be derived from samples kept in the repo.
- Acceptance fixture: `av_testkit::pe_with_section(64 KiB of seeded pseudo-random bytes)`, its 1-byte variant, and a test list containing the fixture's digest → `FUZZY-TLSH-NEAR`. Unrelated random PE → no signal. A 100-byte or constant input → `None`, no signal, no panic.

### 3.3 Icon extraction (`av-scan::pe::resources` + `av-scan::icon`)
goblin's resource parsing is deliberately disabled (`parse_resources = false`, noted as a parser-stress vector). Keep it off and write a bounded walker.

- **Resource tree** (data directory index 2, located through the existing section mapping):
  - `IMAGE_RESOURCE_DIRECTORY` is 16 bytes (named count at +12, id count at +14); entries are 8 bytes (`Name/Id`, `OffsetToData`, high bit = subdirectory, offsets relative to the resource root); the data entry is 16 bytes (`RVA`, `Size`, …).
  - Exactly three levels: type → name → language.
  - Bounds: ≤ 4,096 entries inspected per directory; ≤ 512 directories per file; a visited-offset set against loops; every offset inside the resource directory range; data ≤ 1 MiB.
- **Main icon:** the first `RT_GROUP_ICON` (type 14) resource in directory order, first language. This is the one Explorer shows; later groups in real applications are document-type icons and must not be hashed.
- **`GRPICONDIR`:** `{reserved 0, type 1, count ≤ 64}` followed by 14-byte entries `{bWidth, bHeight (0 = 256), bColorCount, bReserved, wPlanes, wBitCount, dwBytesInRes, nID}`. Pick the largest area, then the highest bit count, then fetch `RT_ICON` (type 3) id `nID`.
- **Decoders** (own code, no `image` crate; output RGBA ≤ 512 × 512, i.e. a ≤ 1 MiB pixel buffer):
  - *DIB:* `BITMAPINFOHEADER` (`biSize` 40/108/124); `biHeight` = 2 × height (XOR bitmap + 1-bpp AND mask); `BI_RGB` only; 1/4/8-bpp with palette (`biClrUsed` or 2^bpp BGRA quads), 24-bpp, 32-bpp; bottom-up rows padded to 4 bytes. Alpha comes from the 32-bpp channel if any alpha ≠ 0, otherwise from the AND mask.
  - *PNG:* signature, then `IHDR` / `PLTE` / `tRNS` / `IDAT` / `IEND`; other chunks skipped.
    - Total `IDAT` ≤ 1 MiB.
    - Inflate with the existing `flate2` (miniz_oxide backend), bounded to exactly `h × (1 + ceil(w × bits / 8))` bytes.
    - Filters 0–4; colour types 0, 2, 3, 4, 6; bit depths 1/2/4/8/16.
    - **Interlaced → unsupported** (no hash).
    - No new dependency.
  - Anything unsupported or malformed → no hash and no signal. Icons are optional content, so this is not `Partial`.
- **pHash** (deterministic integer arithmetic, so stored reference hashes are platform-independent):
  1. Composite on white.
  2. Grey = (299 R + 587 G + 114 B) / 1000.
  3. Area-average down, or bilinear up, to 32 × 32.
  4. Separable DCT-II with a hard-coded Q14 cosine table for the 8 lowest frequencies (8 × 32 entries; a unit test checks the table against `f64::cos`).
  5. Take the top-left 8 × 8.
  6. Threshold = median of the 63 AC coefficients (the plan says median; the Hacker Factor description uses the mean excluding DC).
  7. DC bit = 0 → `u64`.
  - Reject near-flat images (AC energy below a floor) to avoid collisions between blank icons.
- **Match:** Hamming distance ≤ 6 of 64 against the reference set. Hacker Factor guidance: ≈ 5 "probably still similar", ≥ 10 "probably a very different picture".
- **Signal:** `PE-ICON-MASQUERADE`.
  - Source `Pe`, Suspicious / 60 / **25**, T1036.008; the reason names the reference label and distance; evidence is the `RT_ICON` data range (`Evidence::range`).
  - It stays under the PE cap of 35, so it never yields Suspicious alone; it needs another source such as `NAME-*` double extension.
  - Emit only for non-DLL PE images (`IMAGE_FILE_DLL` clear).
  - Report field `icon_phash: Option<String>` (additive).

### 3.4 Reference set and legal
- The repository must never contain Microsoft, Adobe or other third-party icon files (copyright; CLAUDE.md §7).
- Ship **hashes only**: `rules/icons/reference.toml` with `{ id "I-0001", label "pdf-document", class document|folder|archive, phash "<16 hex>", source "…product/version, resource group…", added }`. Cap 4,096 entries.
- A 64-bit perceptual hash cannot reproduce the artwork and is used only for comparison. I regard this as low risk, but it is **not legal advice**.
- Hashes are produced offline on a licensed installation with a developer command (`av-cli icon-hash FILE`) and reviewed before commit.
- pHash matches near-copies of specific artwork, not "document-likeness". Real coverage therefore depends on hashing the genuine icons (Windows `imageres.dll` / `shell32.dll` folder and document icons, Office, Acrobat, archive tools).
- The acceptance test needs none of that. `av-testkit` generates synthetic icons (white page with folded corner and coloured band = "PDF-like"; a folder shape; a gear as negative), plus `pe_with_icon(...)` (adds a `.rsrc` section) and `ico_dib32` / `png_rgba` encoders. The test passes its own reference list.
- Permissively licensed icon sets could add references, subject to a licence check **[?]**.

### 3.5 Tests (plan §4)
- TLSH: as in §3.2.
- Icon:
  - EXE fixture with the synthetic PDF-like icon, both as a DIB and as a PNG → `PE-ICON-MASQUERADE`, verdict Clean alone.
  - With `invoice.pdf.exe` naming → Suspicious.
  - Rescaled and slightly recoloured variant within the threshold; gear icon → no signal.
  - DLL with the same icon → no signal.
  - Second icon group document-like but first group not → no signal.
  - Resource-tree loop, oversize, and count-lying fixtures → no panic, bounded.
  - Interlaced PNG → no hash.
  - DCT table test; hash stable across DIB and PNG encodings of the same pixels.
- H-1 tie-in: an allow-listed file skips `fuzzy` and `icon`.

### 3.6 Fuzz
- `pe_icon_extract`: whole PE → resource walk → group → decode → pHash. Invariants: no panic, pixel buffer ≤ cap, directories visited ≤ cap.
- `icon_decode`: raw `RT_ICON` bytes straight into the DIB/PNG decoders, for better coverage than through a PE.
- `fuzzy_lists_parse`: `families.toml` and `reference.toml` parsers, including `tlsh2` digest parsing of untrusted strings.
- `tlsh_digest`: `build_from` and `diff` on arbitrary bytes never panic (third-party code on untrusted input, inside the worker).

### 3.7 Calibration and threat model
- **System32 (the highest risk of the three WPs):**
  - TLSH: an empty bundled list means zero risk now. Every future family entry must pass calibration; `NEAR` reaches Suspicious alone by design.
  - Icon: once real reference hashes exist, system executables with folder- or document-like main icons will get the signal. `explorer.exe`, `write.exe` and `notepad.exe`-style icons are likely hits **[?]**.
    - 25 points keeps them Clean alone, but 25 + `SIG-INVALID` 20 or another source can cross 40.
    - Run the calibration with the real reference set before merging it, and print every icon hit (the test already prints sub-threshold signals).
    - Fallbacks if 0/0 breaks: lower the score to 20, or tighten the distance. Do not suppress by signature.
- **4Q:**
  - *Bypass:* TLSH-aware padding or reordering; a slightly altered icon beyond the Hamming threshold; a document icon in a non-first group plus a shortcut; an oversized or interlaced PNG icon (unsupported → no hash, a documented blind spot).
  - *Weaponize:* crafted resource trees or icons attacking the decoders (bounds, fuzzing, worker); inflate bombs (exact expected size); list poisoning (compiled in now, signed in Phase 9).
  - *Failure:* legitimate tools with document-like icons (score below threshold); TLSH near-match on shared runtimes or installer stubs (per-entry `max_distance`, `false_positives` field).
  - *Blind spot:* non-PE masquerades (LNK, scripts); icons loaded at run time; packed files whose TLSH reflects the packer.

---

## 4. Docs to update
- `docs/DECISIONS.md`: new entries for K-1/K-2, the reputation definition, the v2 format with no mmap, the H-1 stage matrix and WP order, the `Fuzzy` source and bands, the icon signal and hash-only reference policy.
- `docs/PHASE1_5_PLAN.md` (status, deviations), `docs/THREAT_MODEL.md` (T-111…), `docs/COVERAGE.md` (T1553.002 block list, T1036.008 icon).
- `docs/RESEARCH.md` §5, `THIRD_PARTY.md` (`xorf`; `tlsh2` + NOTICE), `docs/RULES.md` (signer, family and icon list schemas).
- `docs/ARCHITECTURE.md`, `docs/TESTING.md`, `fuzz/README.md`, `CLAUDE.md` (status, crate table), README, and the `av-core` lib doc prefix table (`FUZZY-`, new source).
- `.github/workflows/ci.yml`: the 10 M step, if approved.

## 5. Open questions (answered in §6)
1. K-1: new `SignalSource::SignerList`, or `Policy::decisive_ids`?
2. K-3: accept "no mmap" (heap filter + positioned reads) as the H-6 design?
3. K-4: accept the order C → D/H-6 → E → D/H-1, and that carving and the container walk are never skippable in Phase 1.5?
4. May the 10 M acceptance be an `#[ignore]`d, release-only, blocking CI step?
5. Who produces the real icon reference hashes and the first `trusted` signer thumbprints, and from which product versions? Are data sources for stolen-certificate thumbprints acceptable under their terms **[?]**?
6. Should block-list entries carry an optional signing-time bound (`not_before`) to spare software signed before a certificate was stolen?
7. Should the test seam `TrustProvider` be public API of `av-scan`, or hidden behind a `testing` feature?

## 6. Project decisions on the open questions (2026-11-29)

| # | Question | Decision |
|---|---|---|
| 1 | K-1 decisive block-list signal | New `SignalSource::SignerList` (serde `signer_list`) in `decisive_sources`; only the exact-thumbprint, file-binding block-list signal uses it. |
| 2 | K-3 mmap | No mmap: heap filter + fan-out, positioned reads on a filter hit, deny-write sharing on Windows. Deviation from the plan wording is recorded in DECISIONS. |
| 3 | K-4 order and skippable stages | Order C → D/H-6 → E → D/H-1. Carving and the container walk are never skippable in Phase 1.5. |
| 4 | 10 M acceptance | Not an `#[ignore]`d test: a blocking CI step runs `av-cli hashdb bench` on a freshly built 10 M database in a release build and fails the job if a target is missed (median ≤ 2 µs, RSS < 64 MB, zero false matches). A normal test covers 1 M entries. |
| 5 | Real reference data | Phase 1.5 ships empty `pua` / `revoked-malicious` signer lists, an empty TLSH family list and an empty icon reference set; tests use their own lists. A later, separately reviewed change may add `trusted` thumbprints and icon hashes produced on a licensed Windows installation (hashes only, never icon files), each run through the System32 calibration first. |
| 6 | Block-list signing-time bound | Optional `not_before` field (RFC 3339 date); when set and a trustworthy signing time (counter-signature timestamp) is earlier, the entry does not apply. Without a trustworthy time the entry applies. |
| 7 | `TrustProvider` visibility | Public `av-scan` API, documented as an embedder/test seam; `av-cli` never sets it. |

## Sources
- crates.io API: [xorf](https://crates.io/crates/xorf), [tlsh2](https://crates.io/crates/tlsh2), [memmap2](https://crates.io/crates/memmap2), [qfilter](https://crates.io/crates/qfilter), [fst](https://crates.io/crates/fst), [fastbloom](https://crates.io/crates/fastbloom), [tlsh-fixed](https://crates.io/crates/tlsh-fixed)
- Source read: `xorf-0.13.0` (`src/bfuse16.rs`, `src/prelude/bfuse.rs`, `src/prelude/mod.rs`) from https://github.com/ayazhafiz/xorf; `tlsh2-1.1.0` (`src/lib.rs`, `src/tlsh.rs`, `CHANGELOG.md`, `NOTICE.txt`) from https://github.com/vthib/tlsh
- memmap2 safety text: https://docs.rs/memmap2/0.9.12/memmap2/struct.Mmap.html
- TLSH minimum length, `T1` prefix, pointer to Table II: https://github.com/trendmicro/tlsh
- TLSH bands: https://tech.target.com/blog/implementing_TLSH_based_detection ; threshold 100 as common advice: https://arxiv.org/pdf/2112.05492
- pHash steps and distances: https://www.hackerfactor.com/blog/index.php?/archives/432-Looks-Like-It.html
- CreateFileW share modes (fetched, only skimmed): https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew

## Repo files this brief relies on
- `/home/user/Antivirus/docs/PHASE1_5_PLAN.md`, `/home/user/Antivirus/docs/PLAN_ADDENDUM_HYDRADRAGON.md`, `/home/user/Antivirus/docs/DECISIONS.md`
- `/home/user/Antivirus/crates/av-core/src/decision.rs`, `/home/user/Antivirus/crates/av-core/src/signal.rs`
- `/home/user/Antivirus/crates/av-sig/src/pure.rs`, `/home/user/Antivirus/crates/av-sig/src/signals.rs`, `/home/user/Antivirus/crates/av-sig/src/windows.rs`, `/home/user/Antivirus/crates/av-sig/src/testpe.rs`
- `/home/user/Antivirus/crates/av-scan/src/hashdb.rs`, `/home/user/Antivirus/crates/av-scan/src/engine.rs`, `/home/user/Antivirus/crates/av-scan/src/pe.rs`
- `/home/user/Antivirus/crates/av-testkit/src/lib.rs`, `/home/user/Antivirus/crates/av-rt/src/types.rs`, `/home/user/Antivirus/crates/av-cli/src/lib.rs`
- `/home/user/Antivirus/fuzz/Cargo.toml`, `/home/user/Antivirus/deny.toml`

Not read in detail: `av-rt/src/cache.rs` and `core.rs`, and `pe.rs` beyond the resource and data-directory grep. The implementer should confirm the RVA-mapping helper and the verdict-cache key before relying on §2.6 and §3.3.
