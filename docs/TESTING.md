# Test Strategy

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

## 5. Phase 1.5 WP A–C (carving, duplicates and evidence, reputation and signer lists)

- `crates/av-scan/tests/overlay_carving.rs` (WP A, D-55–D-58): EICAR appended to a minimal PE
  overlay is found at `x.exe / <overlay:0x…>`; embedded PE/zip/7z/RAR objects, section slack and
  certificate-table bytes become child objects with exact extents; SFX-style fixtures for 7-Zip,
  WinRAR, Inno and NSIS give no overlay heuristic signal while their payload is still scanned;
  carving caps make the scan incomplete. The acceptance test
  `acceptance_300_mib_zero_padded_pe_on_disk_is_trimmed_and_detected` writes a 300 MiB padded PE
  and requires the `<trimmed>` child to be detected within the default budget without reading the
  file into memory (Linux and the Windows runner).
- `crates/av-scan/tests/dedup_evidence.rs` (WP B, D-59–D-62): a zip with 1,000 identical members
  is scanned once and every duplicate is listed; 1,000 EICAR members are each Malicious; reports
  are identical with the dedup cache on and off; EICAR evidence is offset 0 / length 68, evidence
  is capped fairly and carries `file_offset` where the object has a position in the file.
- `crates/av-scan/tests/reputation_signers.rs` (WP C, D-64–D-66): unsigned clean → Clean +
  Unknown; an OS-verified signature → Known without changing the verdict; a block-listed test
  signer is Malicious only when its signature binds the file; PUA signers are Suspicious;
  look-alike certificates, unverified `not_before` claims and listed secondary or claimed signers
  never grant trust; trust-provider failures are `Partial` and Unknown; on Windows a System32
  binary is Known. `av-sig` `signers::tests` cover the list format; the schema test in `av-cli`
  covers the report fields and labels.
- Fuzz targets `overlay_carve`, `engine_carve` (also the duplicate, evidence and early-exit
  invariants), `sig_inspect`, `signer_list_parse`.

## 6. Hash database v2 (Phase 1.5 WP D, D-72–D-74)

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

## 7. TLSH and icon pHash (Phase 1.5 WP E, D-75–D-79)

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

## 8. Cost-ordered stages and the allow-only early exit (Phase 1.5 WP D part 2, D-84–D-87)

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

## 9. RAR worker (D-80–D-83)

- `cargo test --workspace` builds the `av-rar-worker` program; the RAR tests of `av-scan` and
  `av-cli` start it from `target/<profile>/` (`av_testkit::rar_worker_program`) and fail if it is
  missing (D-83).
- `crates/av-rar-worker/tests/binary.rs`: the program over real pipes (harmless markers, nothing
  extracted to disk). `crates/av-cli/tests/rar_worker.rs`: `av-cli scan` with the worker next to
  it detects EICAR inside a RAR5; without it (or with another program in its place) the container
  is reported as not scanned and the exit code is 3.
- `crates/av-rar-worker/tests/licence_boundary.rs` (also a CI step): the worker and protocol
  crates never depend on an AGPL crate (`cargo metadata` and `cargo tree` views; SPDX expressions
  evaluated), and only `unrar_sys` builds native code.
- Fuzz targets `rar_proto_decode` (main fuzz workspace: frame decoding and the scanner's client
  against a replayed hostile worker) and `rar_worker_walk` / `rar_worker_serve` (the worker's own
  permissive fuzz workspace `crates/av-rar-worker/fuzz`).
- Spool cleanup (audit finding M-1, D-89): `archive::tests::worker_fallback::
  spool_directory_is_removed_on_every_path` (fake worker that never removes its "spool file":
  done, stopped by the scanner, deadline, every protocol violation, lost worker, a panicking
  sink) and `real_worker_stopped_early_leaves_no_spool` (the audit's probe with the real
  program: a RAR whose first entry is a zip of 8 members, `max_entries = 9`, five rounds);
  `binary.rs` checks `--spool-dir`, the worker's own cleanup when the client hangs up, that a
  killed worker leaves its spool (why the scanner owns the directory) and argument refusal;
  `rar_proto_decode` asserts that the directory is gone after every walk.

## 10. Phase 1.5 audit fixes (D-88–D-94)

- H-1 (D-88), `crates/av-scan/tests/reputation_signers.rs`: a block-listed / PUA signer with
  padding inside the certificate table (`av_testkit::authenticode::pad_certificate_table`) is
  Malicious / Suspicious on the padded object — pure and OS seams, bytes and file, as an archive
  member and on the large-file path (`max_file_size` below the file size) — with the unpadded
  image as control; classic overlay padding after the table is decided on the `<trimmed>` image.
  `av-sig` unit tests check that `inspect_embedded_reader` equals `inspect_embedded` (fixtures,
  truncations, the padded table), stops as `incomplete` on a deadline or read error, refuses an
  oversized non-DER entry, and both paths refuse a table of more than 4,096 entries; the
  `sig_inspect` fuzz target asserts the equality on every input.
- L-1 (D-90): `cfg(windows)` `timestamped_signature_reports_a_past_signing_time`.
- L-2 (D-92): decoy certificates and SubjectKeyIdentifier signers (`av-sig` pure and signer
  tests; `SignerSpec::{decoys, subject_key_id}`).
- L-3 (D-93): the System32 calibration's second pass fails unless it compared every completely
  scanned PE/MZ file of the first pass (and at least one) and skipped stages.
- L-4 (D-93): `hashdb_v2::empty_and_truncated_database_files_are_rejected`,
  `av-cli` `empty_or_truncated_hash_lists_fail_engine_build`.
- L-5 (D-93): `engine::tests::tlsh_library_failure_is_partial` (a `cfg(test)` hook makes the
  TLSH call panic inside its `catch_unwind`).
- L-6 (D-94): `fuzzy_icon::decoy_large_image_does_not_hide_a_document_icon_at_shell_sizes`,
  `resources::tests::shell_size_entries`, `icon::tests::no_signal_for_dlls_or_without_hash`.

## 11. Emulation protocol and client (Phase 6.5 WP A/B part 1, D-102–D-104)

- `av-emu-proto` unit tests: every message round-trips (also at the caps and with 1 MiB data
  frames), every strict prefix is incomplete, frames of the other direction are unknown types,
  every enumeration code is unique, hostile headers and payloads (bad magic, the RAR magic,
  over-long frames, unknown codes, values outside their ranges, invalid UTF-8, empty data,
  trailing bytes) are rejected, and the encoder refuses what the decoder would reject.
- `av-scan/src/emu/tests.rs`: the client against scripted in-process workers over
  `std::io::pipe` — missing, relative and default program, refused launch and invalid requests
  (`Partial`, no worker started), failed handshakes, every fact delivered intact (multi-frame
  sample and dump), each budget kind, unsupported/faulted/failed, reason dedup and cap, a dying
  and a torn worker, a hung worker killed at the deadline, 14 protocol violations, text cleaning.
- Fuzz target `emu_proto_decode` (frame decoding in both directions, and the client against a
  replayed hostile worker).
- The items that were on hold with the worker (D-104) are in section 12.

## 12. Emulator worker (Phase 6.5 WP B part 2, D-105–D-109)

- `crates/av-emu-worker/src/tests.rs` (in-process, `av_emu_worker::emulate`): written-range
  bookkeeping (merging, the 65,536-range bound never loses a write), write → execute once per
  range and self-modification once per page, event/trace/dump caps (event-cap marker last),
  every libmwemu diagnostic format mapped to its `Unsupported` fact, the configuration pin
  (`winver` never set, no endpoint, no SSDT, no console, no dump/trace file, limits mapped, the
  guest file system never initialised — also after an emulation), the x86-64 and x86-32 testkit
  stubs (one 68-byte write → execute range, its dump exactly the EICAR string), code that returns
  → `Exited`, instruction/wall-clock/memory/dump budgets, images that are not PE, a contradicting
  hint, ARM64, `ud2`/`int3`/`hlt`/a null read/an invalid opcode/`jmp $`/a jump into nothing →
  never `Exited`; off Windows a PE image is `Unsupported(format)`, on Windows (`#[cfg(windows)]`)
  the PE stub (x64 and x86) runs with the host DLLs and yields the EICAR dump.
- `crates/av-emu-worker/tests/binary.rs`: the **real program driven by the real client**
  (`av_scan::emu::emulate`): the WP B acceptance for both stubs (one write → execute event, one
  dump equal to EICAR, `Faulted` → `Partial` with its reason, worker version), `Complete` for code
  that returns, the instruction cap (exactly 10,000), the wall clock (500 ms, finished before the
  watchdog), the memory cap, dump size and count caps, an unsupported format, PE images off
  Windows (and on Windows with the host DLLs), argument refusal (exit 64) and a broken session
  (exit 2, nothing after the handshake, empty stderr).
- `crates/av-emu-worker/tests/stdio_isolation.rs` (`harness = false`): a child that isolates its
  handles, makes noise on every channel (including libmwemu's own `println!`) and serves a session;
  its stdout must be exactly whole frames ending in `Done`, its stderr empty.
- `crates/av-emu-worker/tests/libmwemu_guard.rs`: libmwemu resolves to exactly 1.0.2; no libmwemu
  source outside `src/tests/` uses the `tempdir` or `remove_dir_all` crate (D-105 (b); the detector
  has its own positive/negative test); the worker's production sources name no download, ISO,
  maps-folder-creating, guest-file-system or endpoint API.
- Fuzz target `emu_worker_run` (raw bytes into `emulate` with tiny budgets; no panic escapes,
  budgets and caps hold, the outcome round-trips through the worker's frame writer).
  Since D-250 it also asserts that a run ends within its wall-clock limit plus 8 s. **Not
  fuzzed:** the worker loads PE images only on Windows, and the fuzz job runs on Linux, so of
  the image path only the header checks (`image_start`, `import_names`) are fuzzed; the load
  itself is covered by the Windows tests of the real worker (T-152).

## 13. Engine emulation stage (Phase 6.5 WP C, D-110..D-112)

- `crates/av-scan/tests/emulation.rs` with the in-process **fake worker** of
  `tests/support/fake_emu.rs` (a thread that speaks the real `av-emu-proto` session and answers
  with facts the test chooses), on every host: a packed-looking PE whose dump is the EICAR string
  is Malicious with the detection at `x.exe / <emu-dump:0x140001080>` and `EMU-WX-EXEC` on the PE;
  gating (a PE without a packing indication, a non-PE, an allow-listed PE — `emulation` recorded in
  `skipped_stages` — and a `Known` packed PE are never emulated); the per-scan cap (six candidates,
  cap 4: four emulated, two `Partial` with the cap reason; cap 0 = off); `EngineConfig::default()`
  has no emulation; a missing or refusing worker and, off Windows, the real program are `Partial`
  with the reason, never evidence; less time before the scan deadline than the client's grace →
  `Partial`; dumps are never emulated again (also a packed member of a zip inside a dump);
  `EMU-UNPACKED-CLEAN` caps exactly the packer indicators (a `UPX0`-named W+X PE: 35 points
  statically, 10 with a clean dump → Clean; still 35 and `Partial` when the dump budget cut the
  dumps (D-112); a Malicious dump leaves the packer points untouched); identical packed members are
  emulated once.
- **Audit of Phases 6.5 and 7 (D-246, D-247):** decoy `call rel32` into the last section do not
  replace the entry-point run (`decoy_candidates_do_not_replace_the_entry_point_run`: three
  candidate runs, the fourth candidate `Partial`, the entry-point run finds the EICAR dump; with a
  cap of 1 "entry point not emulated: …"); an emulation that ended in an unsupported API, the
  instruction budget or a fault reports `EMU-UNPACKED-CLEAN` but keeps every packer point
  (`incomplete_emulation_does_not_cap_the_packer_indicators`); a dump that does not fit into
  the per-file budget is not scanned (`dumps_are_charged_to_the_scan_budget`).
- **Table bounds (D-248):** `pe::bounds` unit tests and
  `capabilities.rs::import_table_over_the_parsing_bound_is_partial` with the testkit fixtures
  `host_with_shared_import_table` / `host_with_shared_export_name` (many descriptors sharing one
  table, many names sharing one string); the `pe_analyze` fuzz target asserts that goblin never
  returns more imports than the bound. An export table over its bound is left out of the parse
  and nothing else (D-251: `export_names_over_the_bound_are_left_out_of_the_parse` compares the
  facts and signals with the same image carrying one export name;
  `declared_export_counts_are_bounded`; `lookup_work_is_bounded_and_imports_are_walked_only_on_request`;
  `emulation.rs::oversized_export_table_does_not_turn_off_packer_signals_or_emulation`).
- **Second reading of the emulation fixes (D-252):** a cut candidate search keeps every packer
  point (`a_cut_candidate_search_does_not_cap_the_packer_indicators`), an entry-point candidate
  of a packed file runs with the entry-point limits
  (`an_entry_point_candidate_of_a_packed_file_gets_the_entry_point_limits`); the UPX acceptance
  scans a second time with the bundled ML models and must be Clean in both scans.
- **Handover to the unpacked program (D-253):** a run shaped like the real UPX one (the stub
  runs a patched byte, unpacks a clean region larger than the file, the unpacked code calls an
  unimplemented API) caps the packer indicators and stays `Partial`
  (`a_run_that_hands_over_to_the_unpacked_program_caps_the_packer_indicators`); a tiny stub that
  makes the call, a call from the packer's own code, a budget or a fault after a full-size
  region, and a dump shorter than its region keep every point
  (`a_stop_that_is_not_a_handover_does_not_cap_the_packer_indicators`); the predicate itself in
  `emu::tests` (`other_stops_never_count_as_a_handover`); the worker dumps a range across
  adjacent maps (`av-emu-worker` `a_dump_follows_its_range_across_adjacent_maps`).
- **Second reading of the handover rule (D-254):** a stub padded up to the size of the file
  with zeros, one repeated byte or packed data is no handover
  (`emu::tests::a_padded_stub_never_counts_as_a_handover`, thresholds pinned in
  `program_bytes_counts_only_blocks_that_look_like_a_program`; engine:
  `a_stop_that_is_not_a_handover_does_not_cap_the_packer_indicators`); a region that ran
  without its whole dump is `Partial` and caps nothing
  (`emu::tests::a_region_that_ran_without_its_whole_dump_is_partial`,
  `a_dump_shorter_than_the_region_that_ran_does_not_cap_the_packer_indicators`); the worker
  dumps pages the sample made execute-only or inaccessible
  (`av-emu-worker` `a_dump_does_not_depend_on_the_guest_read_permission`) and reports an API
  stop at the calling instruction, not at the return address on the emulated stack
  (`an_api_stop_is_reported_at_the_transferring_instruction`).
- **Real worker, Windows only** (`#[cfg(windows)]`, normal test step): the testkit write → execute
  PE (x64 and x86) is Malicious with the EICAR detection at `x.exe / <emu-dump:0x…>`. Debug
  builds of the emulator are slow, so these tests raise the wall clock to 60 s and the memory to
  1 GiB (as WP B's `tests/binary.rs`); the release defaults (3 s, 512 MiB) run in the System32
  calibration. **On Linux development hosts packed PEs are `Partial`** ("emulation unavailable on
  this platform: PE images are emulated only on Windows"; test
  `real_worker_program_off_windows_is_partial_with_the_platform_reason`) — PE emulation needs the
  host's own Windows DLLs (D-107 (d)).
- **UPX acceptance** (`upx_packed_test_program_unpacks_clean`, `#[ignore = "needs the upx tool"]`,
  blocking Windows CI step "Emulation acceptance (UPX-packed test program)"): the own test program
  `crates/av-scan/examples/upx_target.rs` is packed at test time with the official `upx` (CI:
  release 4.2.4, SHA-256 verified; `AV_UPX` names the tool, otherwise `upx` from `PATH`; the
  packed file is never committed) and must give `EMU-WX-EXEC`, an `<emu-dump:0x…>` child,
  `EMU-UNPACKED-CLEAN` and a Clean verdict with `PE-PACKER-SECTION` present. Local run on
  Windows: `cargo build -p av-emu-worker --release; cargo build -p av-scan --example upx_target
  --release; cargo test -p av-scan --release --test emulation upx -- --ignored`.
- Dedup: `dedup_evidence.rs::dedup_on_and_off_agree_with_emulation` (packed fixtures, nested and
  duplicated, caps 1/2/4, depth and entry limits; dumps include a zip holding the sample itself,
  which is emulated outside a dump and never inside one) compares every report with and without
  the duplicate cache; the `engine_carve` fuzz target runs with the fake worker (shape 4: a W+X
  PE) and checks the cap, that nothing below a dump is emulated, and the D-62 comparison.
- `av-core`: `emulation_is_capped_and_never_decisive`. `av-cli`: the CLI engine has the stage on
  with its defaults; the skipped-stage text names `emulation`. The System32 calibration builds the
  release worker first, prints every emulated file with its `EMU-*` signals and dump verdicts, and
  must stay at 0 Malicious / 0 Suspicious.

## 14. Capability rules (Phase 6.5 WP D, D-114..D-116)

- Unit tests in `crates/av-scan/src/capa/` (`yaml.rs`, `rule.rs`, `matcher.rs`, `facts.rs`,
  `tests.rs`): PyYAML-compatible scalar resolution, duplicate keys, refused aliases/tags/merge
  keys, depth limit; capa's rule validation and quirks (second statement key ignored, `substring`
  inline description, feature de-duplication before `N or more`, `count(string(/re/))` never
  counts, DLL trimming); short-circuit semantics of every statement, distinct-location counts,
  `os: any`, bytes prefixes, the work limit; capa's import symbol variants, forwarded exports and
  the ASCII/UTF-16LE string extraction with its limits.
- `capa::tests`: a positive and a negative case for every file-scope feature kind (`import`,
  `export`, `section`, exact `string`, regex, `substring`, `os`, `arch`, `format`) and every
  statement (`and`, `or`, `not`, `N or more`, `optional`, `count` in all four forms,
  descriptions); `api` at `call` and `span of calls` (DLL part and `A`/`W`); the span window of
  20 calls, unordered; overlapping span matches recorded once (seen through
  `count(match(…))`); `match` over names and namespaces with a `lib` rule, namespaces before
  names, matches flowing from call to span to file scope; every skip reason (unsupported feature,
  no supported scope, call argument, call-argument subscope, inexact dependency, missing
  dependency, cycle, regex, invalid, duplicate) and a basic-block subscope that does not matter
  at span scope; limits and the deadline → incomplete; signal shape (Info, source
  `capability`, 0 points, ATT&CK IDs, metadata in the reason). `bytes`/`number` have positive
  matcher tests (`matcher.rs`); no scope feeds them today (call arguments), which the load report
  shows.
- **Pinned counts** (`bundled_rule_counts_are_pinned`): 663 vendored rules, 273 matched (file
  118, call 80, span of calls 75), and the number of skipped rules per reason; signal IDs are
  unique. Update them only together with an upstream bump or a matcher change and say why in the
  commit message (`docs/RULES.md` §9).
- `crates/av-scan/tests/capabilities.rs` (engine): **acceptance** — the testkit write → execute
  stub's trace, served by the fake worker of `tests/support/fake_emu.rs` (which now also sends
  API calls), matches an own span-of-calls test rule (`CAPA-EXECUTE-WRITTEN-MEMORY-IN-A-NEW-THREAD`,
  Info, T1620) without changing the verdict; negative without the thread call and without
  emulation; static rules on a whole PE (marker string in the overlay) and not on a non-PE; the
  vendored `packed with UPX` on a `UPX0` section; .NET images not matched; the early exit records
  `capabilities` in `skipped_stages`; a string limit makes the object `Partial`; the rule set is
  part of the definitions fingerprint.
- Dedup: `dedup_evidence.rs::dedup_on_and_off_agree_with_capabilities` (own static and dynamic
  rules and the vendored set, emulation traces from the fake worker); the `engine_carve` fuzz
  target runs with the vendored rules and a trace picked by the input, and checks that capability
  signals are Info and absent where stages were skipped. Fuzz targets `capa_rules_parse` (rule
  files, up to eight per input) and `capa_match` (vendored rules over random facts and traces;
  determinism, work limit).
- `av-core`: `capabilities_are_capped_and_never_decisive`. `av-cli`: the CLI engine loads the
  bundled rules; `rules check rules/` prints the capa load report (one OK line, one SKIP line per
  skipped rule, counts per reason) and `rules/capa` equals what is compiled in; the System32
  calibration prints the most frequent capability matches and must stay at 0 Malicious /
  0 Suspicious.
- Changed exact expectations (intentional, refresh "skipped_stages gains capabilities"):
  `early_exit.rs` (`skipped()`, `stage_order_and_skippable_set`,
  `skipped_stages_are_serialized_only_when_present`), `emulation.rs`
  (`allow_listed_objects_are_not_emulated`), `av-cli` `schema_2_reports_skipped_stages` and
  `rules_check_covers_yara_and_behavior` (the repository rule tree now has `capa/`).

## 15. File-infector candidates (Phase 6.5 WP E, D-117..D-119)

- Fixtures: `av_testkit::emu::host_pe` builds, in memory, a plain three-section host (`.text`
  whose entry code calls its own function and `kernel32.dll!ExitProcess` through a real import
  table in `.rdata`) with a last section that is an RWX `.tail` holding the testkit XOR decoder
  (it writes the EICAR string into its own section and jumps there) or a `.rsrc` / `.reloc` data
  section; `infected_host` reaches the decoder through the entry point (`Infection::EntryPoint`)
  or through the host's redirected `call rel32` (`Infection::Epo`), PE32 and PE32+. The plan's
  executable "infector simulator" is replaced by this builder: nothing is executed on the host
  and no PE files are written.
- `crates/av-scan/src/pe/infector.rs` (unit tests): the entry-point and EPO candidates with
  their descriptions; `.rsrc`/`.reloc` tails, single-section images, non-PEs and truncated images
  have none; packed-looking hosts (a packer section name, high-entropy host code, no imports)
  have none; distinct candidates, at most 4 (the rest reported); `jmp rel32` counts; targets
  outside the last section do not; the deadline stops the sweep (reported, a prefix found) and
  the sweep is cut at 16 MiB (reported).
- `crates/av-scan/tests/emulation.rs` with the fake worker (now also `fake_worker_to`, which sees
  the request): every infected host is emulated once, from the decoder (`start_rva`), and is
  Malicious with `VIRUS-SELF-DECRYPT` (Suspicious, 80, 40, T1554/T1027.013/T1140, the hook in the
  reason) and the EICAR detection at `host.exe / <emu-dump:0x…>`; a clean decrypted body leaves
  it Suspicious (40 + the W+X section capped to 10 by `EMU-UNPACKED-CLEAN`, never the virus
  signal); a candidate without write → execute is no evidence (Clean, 20); candidates run in
  order until one self-decrypts, a cap of 1 makes the second `Partial` ("infector candidate
  0x3080: emulation not run: …"); infector runs count against the per-file cap (five members,
  four emulated); negatives: a packed file takes the entry-point path (`EMU-WX-EXEC`, no
  `VIRUS-SELF-DECRYPT`), a UPX-named last section is a packer's shape, `.rsrc`/`.reloc` tails are
  not emulated at all, a `Known` infected host is not emulated.
- **Real worker, Windows only** (`#[cfg(windows)]`, normal test step):
  `real_worker_detects_infected_hosts` (all four hosts Malicious with `VIRUS-SELF-DECRYPT` and the EICAR dump child);
  `av-emu-worker` `infected_hosts_run_from_the_decoder` (each host from the decoder and from its
  entry point). Off Windows the hosts are `Partial` with the platform reason
  (`real_worker_program_off_windows_is_partial_with_the_platform_reason`).
- Real worker on every host (raw code): `av-emu-worker` `raw_code_starts_at_the_requested_offset`,
  `infected_host_tail_decrypts_from_the_decoder`, `image_start_addresses_are_validated` (an RVA
  outside every section or the image is `Unsupported` before anything runs) and, through the
  program and client, `tests/binary.rs` `start_offset_through_the_worker`; the client test
  `the_start_address_reaches_the_worker`; the protocol tests cover the start field's encoding
  (flag 0/1, value, raw-code offset below the sample length).
- Dedup: `dedup_on_and_off_agree_with_emulation` also scans a zip of infected hosts (duplicated)
  next to a packed member. Fuzz targets: `infector_candidates` (raw input and a template host
  with fuzzed code and entry point; bounds, determinism, deadline prefix), `emu_proto_decode` (the
  client sends a start offset), `emu_worker_run` (a fuzzed start address; an invalid image RVA
  runs nothing), `engine_carve` (`VIRUS-SELF-DECRYPT` is 40 points, the `Emulation` source never
  exceeds 40 per object, nothing below a dump).
- `av-core`: `emulation_is_capped_and_never_decisive` (cap 40). The System32 calibration prints
  the file-infector candidates of every top-level PE (reputation, verdict, hooks) and must stay at
  0 Malicious / 0 Suspicious.
- Changed exact expectations (intentional, documented in D-119): `av-core`
  `emulation_is_capped_and_never_decisive` (the flood of emulation signals is now Suspicious 40
  instead of Clean 10, the cap having been raised by the refresh; new exact assertions for the
  virus signal alone and next to the PE cap); `av-emu-proto` `hostile_client_payloads_are_rejected`
  (the `Request` payload is 51 bytes, not 50, and "short" cuts at 50: the start flag is part of
  the payload); `av-scan` `emu::tests::failed_handshakes_are_unavailable` (the expected text
  names `VERSION + 1` instead of the literal 2, which is now the current version).

## 16. EMBER2024 feature parity (Phase 7 WP A, D-120..D-123)

- `crates/av-ml/tests/ember_parity.rs` reads only committed goldens (`crates/av-ml/tests/golden/`,
  produced once by `tools/ember-golden/thrember_golden.py`; Python is never needed to test):
  - `vectorizing_thrember_raw_features_is_bit_exact`: thrember's raw features of the 71 corpus
    files → our vector must hash (SHA-256 of the little-endian `f32`s) to thrember's.
  - `extraction_matches_thrember_on_the_generated_corpus`: the corpus (`tests/corpus`, rebuilt in
    memory; the SHA-256 of every file is checked against the golden) → our raw features must equal
    thrember's except the listed deviations (`DEVIATIONS`, `docs/PHASE7_FEATURES.md` §4), and the
    vector must differ in exactly the listed dimensions (currently 4 of 182,328).
  - `vectorizer_edge_cases_match_thrember`: hand-written records → exact vector bits.
  - `vectorization_matches_thrember_on_ember2024_challenge_lines` (`#[ignore]`: needs the dataset
    in the git-ignored `data/challenge.zip`, or `AV_EMBER_CHALLENGE`): every 16th challenge line
    must vectorize to thrember's hash; `AV_EMBER_GOLDEN` can point to an all-lines golden.
- The corpus contains no real samples: av-testkit images, PEs built by the test's own builder
  (sections, imports incl. `ordlookup` ordinals, exports, relocations, Rich headers, x64 unwind
  data, malformed headers) and hand-built Authenticode signatures (countersignatures, RFC 3161
  timestamps, nested signatures); nothing is executed. `cargo run -p av-ml --example ember_corpus
  -- <dir>` writes it for regenerating the goldens.
- A changed golden is a changed expectation (CLAUDE.md §5): regenerate with the pinned
  environment, explain the behaviour change in the commit message.
- Fuzz target `ml_features` (bytes → raw features → vector; bytes as raw JSON).
  Since D-249 a counting allocator in the target bounds the peak allocation of every
  extraction (16 MiB + 256 bytes per input byte), its time (20 s) and the number of warning
  names (87). Fuzz inputs are small, so this finds large per-byte amplification; growth that is
  linear in a very large file is bounded by fixed caps tested in `features::pe::tests`
  (`repeated_warnings_are_kept_once`, `forwarder_strings_are_not_read_in_the_export_loops`,
  `runtime_function_count_is_capped`).

## 17. Model file and evaluator (Phase 7 WP C, D-124)

- `av-ml::model` unit tests: round trip (encode → load → parts, file length, SHA-256), every
  truncation of a valid file and a trailing byte rejected, each header field corrupted (magic,
  version, header length, feature version/count, objective, tree/node/metadata counts, declared
  length, reserved bytes, base score), node corruption (backward/self/out-of-range children,
  feature index out of range, leaf with a child, non-finite or out-of-range values, unreachable
  nodes), metadata (missing/empty required key, not an object, non-canonical key order),
  signature slot (non-zero scheme or bytes), limits at their D-129 values (depth 32,768 accepted / 32,769 rejected,
  100,000 trees accepted / 100,001 rejected, oversized tree, oversized metadata, oversized file).
- `av-ml::eval` unit tests with hand-built models: strict `<` at the threshold, NaN to the missing
  branch (dedicated or shared), infinities, exact `f32` → `f64` widening between adjacent `f32`
  values, summation in tree order, the logistic link, a depth-256 chain walked iteratively, wrong
  vector length.
- Fuzz target `ml_model_load` (bytes → load → canonical re-encode → five vectors evaluated; finite
  margins, probabilities in [0, 1]). A valid seed (any file produced by `ModelParts::encode`)
  lets the fuzzer reach the evaluator.


## 18. Training pipeline (Phase 7 WP B, D-125..D-128)

- `crates/av-train/tests/cross_check.rs` (part of `cargo test`): models trained by `perpetual` on
  synthetic 2,568-dimensional data (signal spread over many columns because perpetual samples
  columns when there are few rows per column; one column with 10 % NaN) are exported into `.oavm`
  and must give **bit-identical** margins and probabilities in `av_ml::eval` and in perpetual's own
  prediction, on the training and on held-out rows, for the main model and for the monotone model
  (column subset, increasing constraints); raising a monotone feature never lowers the margin and
  features outside the monotone set are ignored; an invalid column map is rejected.
- Unit tests: the bounded line reader (limit across buffer refills, `\r\n`, final line), metadata
  and raw-feature parsing, stratum keys, the pool file round trip (and a truncated pool),
  sampling keys and thresholds, stage-1 counting, de-duplication within and across streams,
  largest-remainder apportionment, ROC AUC with ties, operating points at fixed FPRs (ties never
  exceed the target), the monotone feature set (offsets, size) and
  `appending_never_decreases_the_monotone_features` (zero, random, text and printable padding
  behind an av-testkit PE).
- The real training run repeats the cross-check on every de-duplicated test row (both models)
  and fails if any margin differs; the report (`docs/ML_REPORT.md`) states the count.
- Fuzz target `train_jsonl` (line reader with a 4 KiB limit over a 7-byte buffer, parsers,
  stage-1 counting, de-duplication and row encoding).

## 19. Engine ML stage and calibrated signals (Phase 7 WP D, D-130..D-133)

- `av-scan::ml` unit tests: the thresholds, scores and the SHA-256 values of the committed model
  files they belong to are pinned (`thresholds_and_scores_are_pinned`); the policy intent
  (`scores_follow_the_policy_intent`: HIGH alone `Suspicious`, below `Suspicious` next to a
  Microsoft signature, MEDIUM alone `Clean`, MEDIUM + a 25-point indicator `Suspicious`, MEDIUM +
  an invalid signature or high-entropy code `Clean`, the `Ml` cap 60 below `Malicious`, `Ml` not
  decisive); the bands exactly at and one ULP below each threshold, the monotone agreement and
  NaN; the fingerprint covers both models and the thresholds; malformed model bytes and
  non-finite thresholds are errors; the budget's file-size cap and deadline stop `score`.
- `crates/av-scan/tests/ml.rs` (engine): a PE gets both margins and exactly its band's signal,
  deterministically; with test thresholds (the committed models, every margin flagged) HIGH
  gives `Suspicious` (40) and MEDIUM stays `Clean` (15), both visible in the JSON (`ml.band`);
  text, a DOS `MZ` and a .NET image (CLR header in the testkit PE) are not scored, an archive's
  PE member and a carved PE are; an archive member larger than `max_file_size` is `Partial`
  ("ML stage not completed") without a score; `EngineConfig::ml = None` turns the stage off
  (no result, nothing incomplete); the definitions fingerprint changes with the stage, the
  thresholds and a model; a clean-listed PE skips the stage (`ml` in `skipped_stages`); a
  duplicate takes the first object's result over. `crates/av-scan/tests/emulation.rs`
  (`pe_dump_is_scored_by_the_ml_stage`, fake worker): an `<emu-dump:0x…>` child that is a PE is
  scored.
- `av-cli`: `json_report_shows_ml_results` (the CLI engine runs the committed models, summary
  `ml_models`, `ml` margins on the PE and not on the text file, an `ML-MALWARE-HIGH` signal with
  source `ml`, 40 points and its reason in the JSON and in the human explanation with test
  thresholds, exit code 1); `schema_2_reports_skipped_stages` (the skipped `ml` stage).
- Changed exact expectations (intentional: `Ml` became a skippable stage that exists, so an
  allow-listed PE skips it too): `early_exit.rs::stage_order_and_skippable_set`
  (`SKIPPABLE_NOW` gains `Ml`), the `skipped()` helper used by the gate tests,
  `early_exit.rs::skipped_stages_are_serialized_only_when_present` (JSON list),
  `emulation.rs::allow_listed_objects_are_not_emulated`, `av-cli`
  `schema_2_reports_skipped_stages` (JSON list and human text gain `ml`); each new expectation
  lists the full stage set, so it is as strict as before.
- `av-train calibrate` unit tests: the band rule (HIGH needs both models), counts per class and
  file type, nearest-rank quantiles. The command itself runs on the git-ignored EMBER2024 test
  archives (`docs/ML_REPORT.md` "Engine integration"); its thresholds equal the pinned ones.
- System32 calibration (Windows CI, blocking): the same test now also prints the ML margin
  distribution (count, quantiles, maximum of both models), how many objects reached each
  threshold and band, every object in a band and the 20 highest main margins, and must still
  report 0 Malicious / 0 Suspicious with the model on.
- Latency: `cargo run -p av-scan --release --example ml_latency -- <FILE|DIR>...` (extraction,
  vectorization and evaluation per file, median of 5 runs; median/p95/max over the files).

## 20. Ransomware detection, response and rollback (Phase 8 WP A–D, D-137..D-149)

- `av-core`: `entropy::unit_is_bits_per_byte` pins the entropy scale (0, 8, English text band,
  exactly 1 bit for two values; nothing outside 0..=8 constructs); `ransom_source_needs_two_indicators`
  pins the `Ransom` cap and that one indicator stays below `Malicious`; `response` tests cover the
  P-VK-1 (b) table (trust softens only the irreversible part, never for listed signers, hash
  mismatches, memory findings or interpreters; protected processes never stopped; the opt-in mode
  and its reasons).
- `av-ransom` unit tests: detection (burst alone `Suspicious`, burst + content `Malicious`, slow
  encryption by lifetime counters, rename chains count once, family of workers but not through a
  shell, canary/note/spread, the state table keeps evidence longest, weights below the protected
  root); content evidence and note patterns (positive and negative); canaries (identity, path and
  name matching, never an empty path, removal only of unchanged canaries, links refused); backup
  (pre-write selection with the capture margin, quota and per-file eviction, reload from the
  journal); journal (round trip, damaged lines counted, long lines refused); rollback
  (`tree_rollback_with_last_writer_rule`: two children of a launcher, an unrelated editor, a newer
  edit kept with the pre-attack version beside it, PID reuse not convicted, everything moved kept
  in the store); process response on Linux (suspend / resume / terminate of an own child, a wrong
  creation time refused, own and ancestor processes protected); persistence (snapshot / diff /
  restore round trip on file points, hostile snapshots refused); Windows-only: the WFP test
  (`#[ignore]`, CI step).
- `crates/av-ransom/tests/negative_workloads.rs`: compiler, archiver, photo editor, video export,
  backup tool, database, git checkout, cloud sync and an encrypting sync client through the guard
  pipeline: none `Malicious`; the three bulk-rewrite workloads reach `Suspicious` (burst only).
- `crates/av-quarantine/tests/store.rs::copy_in_keeps_the_original_and_restores_byte_identically`.
- Acceptance (`simulators/av-sim/tests/ransom_acceptance.rs`, `remediation_acceptance.rs`): on
  Linux with the polling development sensor (the test attributes the changes to the simulator it
  started): detect → suspend + terminate → image copy quarantined → `ransom-sim --verify`
  (byte-identical) with a sentinel next to the test directory unchanged; the slow / Base64 /
  random-extension / application-data variant; a run that **finished before detection** (nothing
  to stop: the response records `not-running` / `already-stopped`, every action ok, and the
  rollback still restores every file); the remediation flow (persistence items restored one by
  one, created files removed, modified files restored). Every variant asserts that the rollback
  was not forced by the `max_drain` deadline. The Windows variants (live ETW at 100 ms per file:
  single process with 200 and two children with 400 prepared files, so the tree is alive at
  detection; finished before detection; `remediation-sim --system`) and the WFP test run in the
  blocking CI step "Ransomware guard acceptance (ETW)".
- Response and rollback timing (D-220): `process` tests for running, exited (zombie / exited but
  still referenced) and reaped instances on Linux and, not elevated, on Windows (`AlreadyGone` for
  suspend/terminate, "exited" from inspect, resume an error, another creation time refused);
  `guard` tests: the rollback waits for an ordered event past the stop, a `Lost` notice never
  releases it, the deadline forces it with a warning, and an exited subject's live child is still
  suspended and terminated before the rollback is planned, a rollback blocked by a process
  that could not be stopped runs only after that process has exited (also through `respond`,
  with the deferral warning), and a tree process whose exit cannot be observed refuses the
  rollback with the offline `PID:START` command, suspended members never block a deferral and
  processes the tree starts meanwhile get the allowed stop, a late process whose exit cannot be
  observed refuses the deferred rollback, and the subject's name protection needs an innocent
  parent (unknown, placeholder or protected); `process` tests that protected names count
  only for the exact system paths (not `C:\Windows\Temp\svchost.exe` and look-alikes) and
  that name protection is optional for the guard (ignored for the convicted tree) while OS
  protection is not; `rollback` tests for a rename without
  its old name and for overlapping convictions of one incident (family, then a child alone, and
  offline again: each file restored once, no `.openav-restored` duplicates, a later attack
  rolled back again), for the children variant of the Windows run (writes delivered after
  the rename, a rename without its old name, then a write on the renamed file attributed to
  `System` or to an unknown key: content unchanged, so every file returns to its original
  path), for real newer work (kept; the pre-attack version at the original path or
  `<name>.openav-restored.<ext>`, never a name with the attacker's extension; a second run adds
  nothing) and for an incident split over two convictions that are not each other's
  descendants; `guard` test that a member convicted after an unstoppable head (unknown
  creation time) still gets its own response and is suspended and terminated, and (Linux) the
  same children case through the guard's own events, journal samples and rollbacks, and
  `files_emptied_by_an_overwriting_open_are_rolled_back` (workers stopped inside the open that
  empties their next file, Windows CI run 62, D-244; the sensor side is
  `etw::tests::an_overwriting_open_is_reported_as_a_write`). The Windows ETW cases share one session name and run one at a time (a lock in
  the test).
- `av-cli`: `ransom::tests::guard_run_on_linux_is_passive_and_reports` (start record, canaries
  planted and removed, user file untouched).
- Fuzz targets: `ransom_note` (note patterns, name hint, magic, sampling), `ransom_journal`,
  `persist_snapshot`.
- Backup overhead: `cargo run -p av-ransom --example backup_bench -- [FILES] [SIZE_KIB]`
  (numbers in D-142).

## 22. Recovery assistant (Phase 8 WP E, D-150..D-153)

- `av-ransom::recovery::ntfs` unit tests: data runs with negative deltas and sparse runs; negative
  cluster numbers, zero-length, truncated and over-wide runs and the run cap are rejected; a torn
  record (sector tail ≠ update sequence number) is rejected; the FILETIME epoch.
- `crates/av-ransom/tests/recovery_undelete.rs` over synthetic NTFS images built by
  `av_testkit::ntfs` (boot sector, `$MFT` contiguous and split through an `$ATTRIBUTE_LIST`
  extension record, `$Bitmap`, live and deleted records): deleted files are listed with their
  rebuilt path, size, time and the right state (clusters free, resident, partly reused 1/3,
  unsupported for compression); live files and directories are not; extraction is
  byte-identical with the right SHA-256; `inspect` reports a deleted file, a live file, a live and a
  deleted directory and an empty record, refuses a torn record and one beyond `$MFT`; the volume
  serial is read from the boot sector; a trimmed file is flagged all-zero; reused,
  unsupported, live and re-sequenced records and files over the size limit are refused with
  nothing written; name/extension filters, the listing cap and the record budget; a torn record
  is counted as damaged; non-NTFS input, a broken `$MFT` record and a truncated image are errors.
- `recovery::family` unit tests: the shipped database parses and links only to the No More
  Ransom portal; glob semantics including a pathological pattern; identification from names, a
  note name and the WannaCry header marker; markers outside the file length or from the end;
  bad databases (schema, unknown field, id, empty or path patterns, short markers, `http://`
  links, duplicate ids, oversize) are rejected.
- `recovery::vss` unit tests: strict device-path and relative-path validation, the bounded copy;
  off Windows listing and copying are `Unsupported` and create no file. `recovery::volume`:
  aligned reads equal plain reads.
- `crates/av-cli/tests/recover.rs`: `recover undelete list/extract` on an image file (JSON
  states, the limits text, byte-identical output, no overwrite on a second run, the image itself
  refused as output and unchanged); `recover identify` (WannaCry by name + marker, a synthetic
  note in our own words, the disclaimer; "No known family matched." for an innocent file);
  shadows and drive letters are Windows-only.
- **Windows CI (blocking step "Recovery and boot-record acceptance",
  `crates/av-cli/tests/recover_windows.rs`, `#[ignore]` locally):** creates a client-accessible
  shadow copy of `C:`, overwrites a test file, lists the snapshot through WMI, copies the file
  out through the GLOBALROOT path and gets the pre-change bytes, refuses a second copy over the
  output, and deletes the snapshot. Undelete (up to five fresh 96 KiB files): the temp
  directory must be on `C:`; the file's NTFS reference comes from its handle (`av_fs::file_id`),
  its volume serial must equal the boot sector's, and — race-free, before the deletion — the
  record read raw (`NtfsVolume::inspect`) must be the live file with its own name and sequence.
  After deletion and a volume flush the record must hold the deleted file with its name and
  size, which then extracts byte-identically, is flagged all-zero (trimmed), or is reported
  partly reused with extraction refused (a `NotDeleted` from extraction must show a reuse: in
  use under another name, or freed again with another sequence). A record already reused by
  another file (in use, another name and sequence) or reused and freed again (another deleted
  name, or another kind of record) is recorded and the next attempt starts; if no attempt reaches the deleted record
  the test fails. The name-filtered scan of `C:` must complete without a limit and must list the
  file if its record still holds it after the scan. (The first CI run followed the file by a
  volume-wide scan; the record was reused during those minutes, so the test now follows the
  record itself; changes recorded in the decision log.)
- Fuzz targets `ntfs_mft` (single records and whole images, small limits) and
  `ransom_families` (database text + name + marker matching).

## 23. Boot-record protection (Phase 8 WP F, D-154..D-159)

- `av-boot` unit tests: GUID text/disk order; MBR forms (protective, hybrid, legacy, invalid
  boot indicator, short input); baseline round trip, tamper detection at several offsets and
  with another key, malformed bodies (region outside the disk, partial sector), key files
  (create-new, mode 0600 enforced); EFI signature lists counted by type, truncated and lying
  list sizes flagged; boolean variables; the Secure Boot report never fails and an unknown state
  carries a reason; FAT long-name checksum and short names with NT case flags.
- `crates/av-boot/tests/boot.rs` over `av_testkit::disk` images: protective MBR + GPT with a
  FAT16 ESP (three files with their SHA-256) and an NTFS-like partition, no structural findings;
  a 4,096-byte-sector GPT disk; a legacy MBR disk with FAT32 and NTFS partitions; a damaged
  primary header or entry array is critical and the partitions come from the backup; a destroyed
  backup is critical; the baseline diff reports exactly `MBR-BOOT-CODE-CHANGED`,
  `MBR-TABLE-CHANGED`, `VBR-CHANGED` and `ESP-FILE-CHANGED` (warning) for the matching tampering;
  FAT32 FSInfo changes are not findings but boot-code changes in the same area are; restore of a
  bootkit-style overwrite (MBR, primary GPT, a boot area) on an image file is byte-identical, a
  second restore writes nothing, a tampered baseline is refused; restore refuses a larger disk
  and another sector size without writing; FAT12 long names, a looping FAT16 chain (error on
  that file, no content), a broken long-name checksum (short-name fallback, counted), the file
  limit, a non-FAT volume.
- `crates/av-cli/tests/boot.rs`: baseline with a new key, check without findings, tamper →
  exit 2 with exactly the two expected codes, dry-run restore writes nothing, `--region mbr`
  then a full restore gives the original image, a forged baseline exits 3; restore refuses
  another geometry; `--scan-esp` finds EICAR in `bootx64.efi` (exit 2); the Secure Boot report
  is JSON; `--disk` is Windows-only and `restore` has no `--disk` option.
- **Windows CI** (`crates/av-cli/tests/boot_windows.rs`, same blocking step as WP E): reads
  `\\.\PhysicalDrive0` read-only — no critical structural findings, a baseline and an
  immediate re-check without critical differences, the CLI baseline/check with a DPAPI key;
  the Secure Boot report is consistent (registry and variable agree when both are known).
- Fuzz targets `boot_mbr_gpt`, `boot_baseline`, `boot_fat`. Cross-checks on the development
  machine (not in CI): `sgdisk`-made GPT, `mkfs.fat` + `mtools` FAT12/16/32 images with long
  names, `mkntfs` + `ntfscp` NTFS image — results identical to the tools' own (D-154).

## 24. Self-protection tamper tests (Phase 9 WP G, D-176, D-177)

The Linux part of the Phase 9 acceptance ("tamper tests raise alarms", `docs/PHASE9_PLAN.md`
§2) is `crates/av-service/tests/tamper.rs`: a private installation in a temporary directory
(copy of the worker, test update key), one test per row of the tamper table, each asserting that
the check finds the change and that an `alarm` record of the expected kind is in the verified
log. No test changes anything outside its temporary directory.

| Test | Tamper action | Alarm |
|---|---|---|
| `tamper_definitions_modify_delete_add` | modify, delete, add a file in the active set | `tamper.definitions` |
| `tamper_ml_model_byte_flip` | flip a byte of a delivered model (committed models + thresholds) | `tamper.definitions` |
| `tamper_update_manifest_rejections` | edited, unsigned, wrong key, expired, older counter replayed, rotation without the cross-signature | `update.rejected` (alarm except for expiry) |
| `tamper_update_state_rollback_and_edit` | roll the state file back / edit it while running; roll back while stopped | `tamper.update_state` |
| `tamper_event_log_edit_delete_reorder_truncate_anchor` | edit, delete, reorder, truncate a record, put an old anchor back, remove the log (while running on Unix; on Windows the running writer holds the segment without `FILE_SHARE_DELETE`, so removal and renaming are asserted to fail with a sharing violation), and remove the log while the service is stopped (every platform: detected at the next start) | `tamper.log` (new segment, `log.tampered` first) |
| `tamper_configuration` | edit `service.toml` | `tamper.config` (once) |
| `tamper_binary_modified_and_planted` | replace the worker program, plant a module | `tamper.binary` (`modified`, `appeared`) |
| `tamper_key_file_replaced` | replace `install.key` (and restart) | `tamper.key`, then `tamper.log` |
| `tamper_data_directory_exposed` (Unix) | `chmod 755` the data directory | `tamper.data_dir` |
| `tamper_ipc_client_unexpected_image` | client from a non-allowed image | `tamper.ipc_client` |
| `tamper_ipc_client_privileged_verb_from_agent` | `check_integrity`/`authorise_stop`/`apply_update` from the agent role | `tamper.ipc_client` |
| `tamper_service_stop_unauthorised` | stop request without / after an authorisation, and a second stop | `tamper.stop_attempt` |
| `the_monitor_loop_finds_tampering_without_a_request` | edit the configuration with a 1 s interval | `tamper.config` from the monitor loop |

Unit tests in `av-service::integrity`: change, restore, removal, link replacement, expected-digest
items, planted modules (bounded per check), exposed directories, registration validation, SCM
snapshot diffs; on Windows `scm_win::tests` reads the registration of the `EventLog` service
twice (stable, complete) and a missing service (`None`). The Windows-only rows (pipe squatting,
SCM stop and configuration changes, watchdog) belong to the WP K Windows CI step.

## 25. Service clients (Phase 9 WP J, D-178, D-179)

`crates/av-service/tests/clients.rs` runs the real `av-cli` program (built by
`cargo test --workspace` for av-cli's own integration tests) and `crates/av-agent/tests/relay.rs`
the real `av-agent` program (`CARGO_BIN_EXE_av-agent`: a program is built only for the
integration tests of its own package, so the agent tests live there and share the service's test
helpers) against a service core in the test process; the service allows exactly the program
under test (path + SHA-256) and the clients are told to expect the test binary as the server
(`--server`). The service's client verifier primes its hash cache at start (image hashed between
two `stat`s, cached only when unchanged and equal to the allowed hash), so a client's first
request is not delayed by hashing a large debug image under the IPC deadline; `sha2` is built
optimized in the dev profile for the same reason.

| Test | What it shows |
|---|---|
| `cli_service_status_alarms_check_stop_and_update` | `status` (human, JSON; exit 1 once integrity findings exist), `alarms` (escaped human text, exact JSON, `next_since` cursor), `check` (0 intact, 1 with `tamper.config`), `authorise-stop` (one stop accepted, reason logged), `update-apply` with a relative directory (made absolute) and a refused replay (exit 3, `service_error`) |
| `cli_refuses_an_unexpected_server` | a client expecting another server image exits 3 and sends nothing |
| `cli_privileged_verbs_need_the_cli_role` | `check` from an image allowed only as agent: exit 3, one `tamper.ipc_client` alarm |
| `tlog_verify_reports_intact_tampered_and_sealed_segments` | intact log (0), an edited record (1, JSON names the current segment), after the service sealed it (0, sealed segment listed), a wrong key (1) |
| `agent_relays_new_alarms_to_its_session` (av-agent) | the agent relays an alarm written after it connected and not one written before |
| `agent_reports_an_untrusted_server_and_sends_nothing` (av-agent) | wrong server image: one `agent_untrusted_server` line, no connection, no service-side alarm |

Unit tests: `av-cli::service` (exit codes, escaping, summaries, mismatched responses as errors,
request bounds, target resolution, verification rendering), `av-agent` (escaped lines, JSON,
targets), `av-tlog` `offline_verification_of_a_log_directory`. Fuzz target
`ipc_client_render`: any decodable response rendered for every command never panics, never
puts a control character into human output, always yields valid JSON lines, and an error
response never exits 0.


## 26. Worker, service, watchdog, response, real-time and the Windows acceptance (Phase 9 WP D–F, H, I, K; D-169..D-175)

All of these run in `cargo test` on Linux and Windows; they need the `av-worker` program next to
the test binaries (`cargo test --workspace` builds it; with `-p av-service` run
`cargo build -p av-worker` first, the tests fail with that hint otherwise).

| Test | What it shows |
|---|---|
| `av-worker` unit tests, `crates/av-worker/tests/client.rs` | protocol and report bounds (strict UTF-8, unknown JSON fields refused, a report that fails its bounds is a protocol error); the real worker through `WorkerPool` with the compiled-in definitions, with a delivered rule, and with a set that does not load; a hanging fake worker killed at the deadline and replaced; a lying fake worker is a protocol error (Unix) |
| `av-sandbox` unit tests | development backend: exact environment, kill, helpers of an exited worker killed with it; Windows: an AppContainer child (`cmd.exe`) writes only into its granted directory, MSVC quoting |
| fuzz targets `worker_proto`, `service_config` | the worker's frames, responses and reports; the service configuration (`Config::parse`, rendering round trip) and the `ml-thresholds` artefact (`parse_thresholds`) |
| `crates/av-service/tests/core.rs` (WP E) | start and restart with an intact continuing log, IPC status/ping/alarms with heartbeat progress, a signed update applied through the worker, unsigned and non-compiling updates rejected, fallback to the last known good set |
| `crates/av-service/tests/watchdog.rs` (WP F, Unix) | `av-service watchdog --supervise` with the real programs: SIGKILL and then SIGSTOP of the service each lead to a new service process and one more `service.restarted` alarm (source `watchdog`) in one intact log; `watchdog` unit tests cover progress, freeze, death, the start grace, a requested stop, an SCM-made restart (pid change) and the bounded queue |
| `crates/av-service/tests/response.rs` (WP H) | every P-VK-1 row with a real quarantine store: decisive Malicious quarantined, trusted file softened to alert-and-ask, no softening for a script host, a listed signer or a hash mismatch, score-only and Suspicious alert only, clean not recorded, a file changed after the scan is not quarantined (TOCTOU), passive mode alerts only; `response` unit tests hold the addendum's rows |
| `crates/av-service/tests/realtime.rs` (WP I) | EICAR in a watched root that contains the service's own data directory is quarantined and logged (no records about the data directory), a clean file is scanned without a record, a YARA rule from a signed update reaches the real-time path |
| `crates/av-service/tests/windows_scm.rs` (WP K, Windows, `#[ignore]`) | the Windows CI step "Service self-protection acceptance (SCM tamper tests)": installs `OpenAV` and `OpenAVWatchdog` from a private install directory and plays the Windows rows of the tamper table — pipe squatted before the start (`tamper.pipe_squat`, then served), a test binary as IPC client (`tamper.ipc_client`), the genuine CLI answered, EICAR in a watched directory quarantined by the AppContainer worker, `sc stop` refused (`tamper.stop_attempt`, still running), the watchdog stopped (`tamper.watchdog`, running again), `service.toml` edited (`tamper.config`), a module planted (`tamper.binary`), `sc config start= demand` (`tamper.service_config`), the service process killed (`service.restarted` from the watchdog, a new process) — then authorises the stop with `av-cli service authorise-stop` and uninstalls both services. It refuses to run when an `OpenAV` service exists. Never run it on a development machine (CLAUDE.md §5). |

The phase acceptance "tamper tests raise alarms" is the union of §24 (Linux, every
platform-independent row), the watchdog test above (kill/freeze) and the Windows CI step (the
SCM rows).

## 27. Remote analysis: sandbox detonation and the LLM analyst (Phase 11, D-180..D-189)

No test talks to a real sandbox or model: `av_testkit::mock_http::MockServer` is a loopback
HTTP/1.1 server that records every request; the only sample is the EICAR test file.

- `av-remote` unit tests: endpoint rules (loopback-only plain HTTP, user info, query, fragment,
  control characters, odd paths and ports refused), the response parser (Content-Length, chunked,
  interim 1xx, EOF bodies, every cap, ambiguous framing refused), request validation (header
  injection, reserved headers, redacted secrets), multipart encoding, secrets, the analysis log
  (append/reopen/verify, concurrent writers, edits/removals/reordering/unterminated/unknown fields
  detected, a damaged log is never extended, oversized payloads replaced) and consent (grant,
  revoke, implied scopes, other endpoints, logged refusals, `once` not persistent).
- `crates/av-remote/tests/transport.rs`: `system_transport()` (WinHTTP on the Windows runner, the
  plain client elsewhere) and the plain client against the mock server — request shape, no
  redirects followed, body limit, timeout, refused connection, malformed framing.
- `av-detonate`: bounded lenient helpers, the report subset (old and new CAPE shapes, odd types,
  caps on 1,000-entry lists, depth limit in kept fields, iterative skipping of deep unknown
  fields, error objects, oversize, non-objects), API answers, signal mapping and its policy
  properties; `tests/cape.rs` against a mock CAPE: no consent → zero requests and a logged
  refusal (also for another endpoint and after revocation); lookup miss → upload (neutral name,
  EICAR content, token header) → backoff polling (fake clock) → report → logged records in order;
  reuse of an existing report without upload; lookup-only miss; consent-once; and every failure
  logged (deadline → `timeout`, `failed_analysis`, HTTP 500, malformed/error/oversized report,
  unreachable server).
- `av-llm`: evidence redaction (path, file name, stem, container paths never sent; `<`/`>`
  escaped; size bound), prompt fencing with fresh nonces, envelope parsing (refusal, truncation,
  tool use, oversize), strict vote parsing (prose, two objects, extra keys, wrong types, ranges,
  malformed ATT&CK ids rejected) and the policy properties (alone never `Suspicious`, never
  decisive even if forged, never lowers a verdict or score, raises by at most 25 — over a grid of
  base signal sets, verdicts and confidences); `tests/analyst.rs` against mock providers: request
  shape (headers, model, effort, structured output, fallbacks, no tools, no path/file bytes), the
  exact evidence and the vote in the log, OpenAI-compatible provider on loopback, and every
  non-vote logged (refusal, injection text, extra keys, HTTP 529, timeout).
- `av-core`: `detonation_is_capped_below_malicious_and_never_decisive`,
  `llm_vote_is_capped_below_suspicious_and_never_decisive`.
- **Acceptance** `crates/av-cli/tests/phase11_acceptance.rs` (real binary, mock CAPE + mock
  Claude API): consent without `--accept` records nothing; `analyze --detonate` on EICAR gives the
  detonation, the vote, the evidence (no file name) and a `malicious` combined verdict; the log
  holds consent, lookup, submission, report, request and vote records in a valid chain,
  `analysis-log verify` agrees, tampering is detected, secrets are absent; a deadline and a refusal
  are logged as `detonation_failure`/`timeout` and `llm_failure`; without consent nothing reaches
  either server and both refusals are logged; `--dry-run` sends nothing; bad configurations
  (insecure remote http, user info, unknown keys, a key in the file) are refused.
- Fuzz targets: `http_response_parse`, `analysis_log_verify`, `cape_report_parse`,
  `cape_api_parse`, `llm_response_parse` (60 s each locally without findings).

## 28. Driver protocol (Phase 10 WP B1, D-210)

No driver is loaded, installed or started by any test, locally or on CI (the driver runs only in
the maintainer's test-signing VM, `docs/VM_SETUP.md`, PHASE10_PLAN §6).

- `av-driver-proto` unit tests: the exact byte layout of an `ExecRequest`, `ExecVerdict`, `Stats`
  and every control message; the port name constants; the driver entry points
  (`encode_exec_request`, `encode_stats`, `decode_exec_verdict`, `decode_control`) check kind and
  length, and `decode_control` refuses more than 24 bytes before decoding; header errors
  (truncation, magic, version, kind, reserved, trailing bytes, body lengths); request field rules
  (PID, IMAGE/DATA exclusivity, unknown flags, cut-path flag only on a full path, unit count vs
  body length, the 1,024-unit cap, NUL units, reserved bytes, creation time 0 allowed); unknown codes and
  non-zero reserved bytes in verdicts, modes and statistics; the Filter Manager header layout.
  Seeded property tests (xorshift, no dependency): 20,000 random valid messages round-trip
  canonically and every prefix and extension fails; 5,000 single-byte mutations either fail or
  re-encode to the mutated bytes; 50,000 random bodies behind valid headers never panic and are
  canonical when accepted (the test asserts that over 1,000 are accepted, so the property is not
  vacuous). `cargo check -p av-driver-proto --target x86_64-unknown-none` checks the `no_std`
  build.
- Fuzz target `driver_proto_decode` (`fuzz/`): every decoder (generic, both directions,
  `decode_exec_verdict`, `decode_control`) never panics and agrees with the others; accepted
  messages pass `validate`, re-encode to the same bytes and are refused by a one-byte-short
  buffer; the same after splitting a Filter Manager header. Seed inputs: one valid message of
  each kind, with and without the Filter Manager header (generated, not committed).

## 29. Driver client, dispatcher and `av-cli driver` (Phase 10 WP B2, D-211, D-212, D-214)

Still no driver anywhere: every test runs against `av_driver_client::mock::MockPort`, a scripted
driver that refuses replies after its own timeout (as `ERROR_FLT_NO_WAITER_FOR_REPLY` does) and
decodes replies and control messages with the driver's own entry points (`decode_exec_verdict`,
`decode_control`).

- `av-driver-client` unit tests: the exactly-once answer slot, saturating counters, the default
  reply deadline below the driver timeout, both readings of the transferred byte count.
- Integration tests (`crates/av-driver-client/tests/dispatch.rs`): verdicts follow scan results
  (clean/suspicious allow, malicious block, failed scan → allow with the error fallback); a held
  scan is answered `Allow` **while the mock driver still waits** and is then reported once as a
  late result; `block_suspicious` and the session mode reach the driver; a full queue is answered
  at once with the overload fallback; garbage, service-direction messages and a request without a
  reply buffer are counted and reported while the next request is still served; `Stats` arrive
  through the get loop without a reply; a disconnect stops the receivers and is reported once per
  receiver; `stop()` answers the running and the queued request at once (the running scan is
  reported late, the queued one never scanned); 300 concurrent requests get exactly one in-time
  reply each with the right message and request IDs; a refused mode or a bad setting (zero
  threads, a deadline at or above the driver timeout) prevents start; controls and `read_stats`
  without a dispatcher (requests meanwhile answered `Allow` and counted, driver refusals passed
  on, no statistics → error); the mock delivers statistics like the driver (inside the
  `QueryStats` call, withdrawn with `0x80070079` when no `get_message` picks them up: a
  `request_stats` nobody reads for fails, `read_stats` on the same port succeeds; Windows CI
  run 63, D-245); a refused request or a lost port ends `read_stats` at once.
- Windows-only unit tests (`av-driver-client::windows`, Windows CI runner):
  `FILTER_MESSAGE_HEADER` / `FILTER_REPLY_HEADER` sizes and offsets match the protocol's
  statement; connecting to a port that does not exist fails cleanly; `HRESULT_FROM_NT` and Win32
  forms of the driver's statuses map to the same errors.
- `av-cli` (`driver` module tests, Linux): `run_listen` with the real engine over the mock driver
  blocks an EICAR file (built at run time), allows a clean file, fails open on a missing file,
  sets the mode first and ends with the driver's statistics; a disconnect ends the session with
  exit code 3; statistics render in the driver's counter order; request paths map to openable Win32 paths
  (NT `\Device\…` and `\??\` names, Win32 paths unchanged) on every platform. `av-cli driver …` exits with an
  error outside Windows.
- VM acceptance (PHASE10_PLAN §6, maintainer): the real port, `STATUS_TIMEOUT`, the
  transferred-length reading, the `fltlib` status form and the deadlock test are verified there.

## 30. Minifilter driver (Phase 10 lane 10a, D-200..D-209)

The driver is **never loaded** on a development machine or a CI runner; what can be verified where:

- **Host tests** (`cd driver && cargo test -p av-driver-logic`, Linux and the CI `driver`
  workflow): `policy` (the full mode × outcome table — only `Block` in `Enforce` denies; every
  failure outcome allows; the mode cell round-trips and unknown raw values read as `Audit`; the
  verdict timeout is a compile-time bounded constant), `inflight` (admits exactly `max`,
  releases on drop, never exceeds the bound under 16 contending threads), `client` (one client,
  PID 0 refused), `protected` (insert/contains/remove/clear, PID 0, duplicates use one slot, a
  full table is an error and nothing is silently dropped, 8 threads inserting the same PID leave
  exactly one entry, distinct concurrent inserts fill distinct slots), `access` (exactly the
  denied rights are removed from `PROCESS_ALL_ACCESS` and from all thread rights, reading rights
  stay, kernel handles / self-access / unprotected targets untouched, documented numeric values),
  `section` (image and executable data sections are decision points, data sections and
  `SyncTypeOther` are not, pass-through rules) and `volume` (local file systems attached,
  network/RAW/unknown declined), `stats` (one counter per outcome, `Audit` counts a block
  without a denial, counters saturate at `u64::MAX`, the wire `Stats` encodes with the protocol
  crate), `control` (mode changes and protect/unprotect only from the client, the client cannot
  unprotect itself, a full table is reported, `QueryStats` asks for a `Stats` message, malformed
  input changes nothing, the length gate before any copy) and `exchange` (a reply counts only at
  exactly `EXEC_VERDICT_LEN` bytes, decoded and with the request's ID; replies for another
  request, short/long/garbage replies, timeouts, disconnects and failures map to their
  fail-open outcomes; paths are cut at 1,024 units with the truncation flag; the timeout is a
  negative 100 ns value). The protocol crate's own tests and fuzz target belong to lane 10b.
- **Kernel crates on their real target** (CI `driver` job on `windows-2022`, D-207):
  `cargo fmt --check`, `cargo clippy --workspace --all-targets -D warnings`, release build,
  `infverif`, `inf2cat`, throw-away test signature. Compile-time assertions check the access
  rights against the kernel headers and the registration size.
- **Linux development container** (not CI, D-200 (f)): the kernel crate is type-checked, linted
  and linked with `lld-link` against bindgen output generated from the WDK NuGet headers and
  import libraries with the same `bindings_spec.rs`; the resulting image was inspected
  (native subsystem, `FORCE_INTEGRITY`, imports only from `ntoskrnl.exe` and `FLTMGR.SYS` — the
  Filter Manager port, name, file-ID, volume and message APIs, `MmCopyMemory`, pool and object
  callbacks, no CRT import —, the `PsProcessType` access compiled to one IAT load plus one
  dereference like C's `dllimport`).
- **Test-signing VM** (maintainer only, `docs/PHASE10_PLAN.md` §6): load/unload, audit and
  enforce runs with the 10b client, handle protection, one hour of use, Driver Verifier, and the
  clean-state check after uninstall.

## 31. Local detonation in Windows Sandbox (D-420..D-426, `docs/WSB_PLAN.md`)

CI runners have no nested virtualisation, so Windows Sandbox never runs in CI.

- `av-detonate` unit tests: the `.wsb` text (networking off by default and on only when asked,
  input read-only, output writable, vGPU/clipboard/audio/video/printer off, `ProtectedClient`
  on, fixed logon command, escaping and path refusals), the job (launch kinds, refusals), the
  result parser (round trip, every list cap enforced while reading, every field check, hostile
  strings neutralised, size cap), the signal mapping (alone `Suspicious` 60 at most, never
  `Benign`/`Malicious`, one signal per rule, ATT&CK ids merged, alerts outside the tree not
  scored), the recorder accumulator (tree, caps, recorder excluded) and the preflight order.
- `crates/av-detonate/tests/wsb_runner.rs`: the whole host flow with a scripted sandbox and a
  fake clock — success with signals and log records, missing consent (nothing started), the
  networked endpoint's own consent, preflight and file-type refusals, timeout, start failure,
  flooded output folder, malformed/foreign/oversized results, a planted symlink, a sandbox that
  does not close; the sandbox is closed on every path.
- `av-cli` unit tests (`wsb.rs`): the recorder guard, options, and `record_with` with a scripted
  sensor whose events make the built-in Run-key rule fire; the result it writes is accepted by
  the host parser. Integration test `crates/av-cli/tests/wsb.rs`: consent endpoints, argument
  checks, the logged refusal off Windows, `wsb-record` refusing outside the sandbox.
- Fuzz target `wsb_result_parse` (result and job parsers).
- End to end: the manual acceptance in `docs/WSB_PLAN.md` §6 on a Windows 11 Pro PC.
