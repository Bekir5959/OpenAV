# Test Strategy (SKELETON)

## 1. Layers

| Layer | Where | What |
|---|---|---|
| Unit | Linux CI + Windows CI | pure logic, parsers, verdict combination |
| Fuzz | Linux CI (cargo-fuzz) | one target per parser (`fuzz/`) |
| Windows integration | `windows-latest` runner | Win32 adapters, service installation (the runner is admin), named pipe ACLs |
| End-to-end | Local Windows 10 VM | ETW, AMSI, USN, device arrival, simulators, (P10) test-signing driver |
| FP set | Local VM | clean Windows + common software is scanned, the FP rate is reported |
| Performance | Local VM | file open latency, CPU/RAM |

## 2. Safety rules

- Real malware is **never** run on the host machine and never enters the repository (`/samples` and `/data` are in gitignore).
- The EICAR test string is not kept in the repository as a file; it is generated at runtime in tests (because of Defender and GitHub scanning).
- Simulators: the `--i-am-in-a-vm` flag + a test directory check + touching only files they created themselves, marked with a signature header (T-41).
- Defender is active on the Windows runner; EICAR tests run in an exclusion folder or in memory.
- Signed fixtures are synthetic (`av_testkit::authenticode`, D-65): structurally valid Authenticode
  with the right digest and a meaningless, self-described certificate. Tests build their own
  signer lists from these certificates; no test certificate ever goes into
  `rules/signers/signers.toml`. On platforms without an OS trust decision, tests inject one with
  `Engine::with_trust_provider`; Windows tests use real System32 binaries.

## 3. EICAR variants (Phase 1 acceptance criterion)

plain file · inside a ZIP · nested ZIP · 7z · RAR · inside an ADS · long path · Unicode name · USB (P3).

## 4. Hardware baseline

The target CPU baseline is x86-64-v1 (SSE2). Release binaries must also run on older x86-64 CPUs without SSSE3/SSE4.1/AVX (pre-2011 class) running Windows 10.

## 5. Hash database v2 (Phase 1.5 WP D, D-72–D-74)

- `crates/av-scan/tests/hashdb_v2.rs` (normal tests, debug build): builder/loader round trip at
  1,000,000 synthetic digests (every member found, 1 M non-members missed, zero false matches,
  the filter's false-positive count printed), equivalence of our BinaryFuse16 query with
  `xorf::BinaryFuse16::contains` for 1 M members and 1 M non-members, one rejection test per
  validation rule (flipped body byte, unsorted and duplicate records, wrong fan-out, each filter
  descriptor invariant, filter false negative, trailing and truncated files, header fields,
  padding and signature slot, labels), the kind/slot check, format auto-detection and the
  engine's `Partial` result on read errors.
- **10 M acceptance** (median ≤ 2 µs, peak RSS < 64 MB, zero wrong answers): not a test but the
  blocking Linux CI step "Hash DB v2 acceptance" (decision §6.4): `av-cli hashdb synth` writes
  10 M synthetic digests, `hashdb build` builds the database, `hashdb bench` runs 1 M lookups
  (99 % unlisted, 1 % listed) in a fresh release process and exits non-zero on a missed target.
  Peak RSS is `VmHWM` on Linux and the peak working set on Windows. Run it locally the same way
  (≈ 1 GB of temporary disk, ≈ 670 MB of RAM for the build).
- Fuzz target `hashdb_v2_open` (raw images, images with a recomputed body hash, mutated builds).

## 6. TLSH and icon pHash (Phase 1.5 WP E, D-75–D-79)

- `crates/av-scan/tests/fuzzy_icon.rs` (normal tests): the WP E acceptance — a 64 KiB seeded
  pseudo-random PE and its 1-byte variant are within the TLSH near band of a test list
  (`FUZZY-TLSH-NEAR`, Suspicious alone, never Malicious), an unrelated PE gets no signal, small,
  constant and non-PE objects get no digest; an EXE with the synthetic PDF-like icon as a DIB and
  as a PNG gets `PE-ICON-MASQUERADE` (Clean alone, Suspicious as `invoice.pdf.exe`), rescaled and
  recoloured variants match, gear/folder icons, DLLs and a document-like second group do not;
  hostile resource trees (loops, aliasing, lying counts, oversize, out-of-range offsets) and
  hostile icons (truncation, corruption, 513 px, `BI_BITFIELDS`, inflate bomb, unknown critical
  chunk, > 1 MiB `IDAT`) are rejected without a panic; interlaced PNG and flat icons give no hash
  and a complete scan; the same pixels decode identically in every DIB/PNG encoding; results are
  identical with the dedup cache on and off; the report fields are additive.
- Unit tests: `fuzzy::tests` (bands, tie-breaking, list rejections, merge), `icon::tests` and
  `icon::phash::tests` (cosine table against `f64::cos`, coverage sums, flat images, size
  stability), `pe::resources::tests`, `lists::tests`, `av-cli` `fuzzy::tests` (list loading,
  `icon-hash`), `av-core` `fuzzy_matches_are_capped_and_never_decisive`.
- Every icon is drawn at run time by `av_testkit::icons` (no third-party icon files); the family
  lists and reference sets are the tests' own (the bundled ones ship empty).
- Fuzz targets `pe_icon_extract`, `icon_decode`, `fuzzy_lists_parse`, `tlsh_digest`.
- The System32 calibration prints every `FUZZY-*` / `PE-ICON-*` hit (0/0 with the empty lists).

## 7. Cost-ordered stages and the allow-only early exit (Phase 1.5 WP D part 2, D-84–D-87)

- `crates/av-scan/tests/early_exit.rs` (normal tests): the stage order and skippable set; a
  clean-listed PE skips `fuzzy` and `icon` (no `FUZZY-*` / `PE-ICON-MASQUERADE` although the test
  family list and reference set match it, every other signal and the status unchanged); a trusted
  signer skips only with the injected OS decision; EICAR inside a clean-listed PE and appended to a
  trusted signer's image stays Malicious with nothing skipped; a digest in both databases, a
  harmful name, a `Partial` status (carving cap), a listed `pua` / `revoked-malicious` signer
  (also an unbound claim without a signal) and a prefix scan skip nothing; carved and `<trimmed>`
  children are gated on their own digest; duplicates are rescanned when their own name changes
  the gate outcome (both orders) and listed inputs give identical reports with the dedup cache on
  and off; `skipped_stages` is serialized only when present; the engine's definitions
  fingerprint changes with the rule pack, each database and list, and the policy.
- `av-rt`: `cache::tests::hit_requires_same_definitions` and
  `tests/pipeline.rs::definitions_change_rescans_cached_outcomes` (one rescan per definitions
  change, cached again afterwards). `av-cli`: `schema_2_reports_skipped_stages` (JSON and label).
- Fuzz target `engine_carve` rescans every input with a clean-hash list chosen from its own
  objects (with and without the dedup cache) and checks the gate's guarantees for every object
  with `skipped_stages`, that a Malicious object never has any, and the on/off identity.
- The System32 calibration prints the skipped-stage histogram (empty without allow lists), then
  rescans every completely scanned top-level PE/MZ file with all their digests on a clean-hash
  list and requires identical verdicts (design §2.9).
- Signed fixtures without packed-code heuristics come from
  `av_testkit::authenticode::{minimal_pe_low_entropy, sign_image}`.
