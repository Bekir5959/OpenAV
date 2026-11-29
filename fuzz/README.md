# Fuzz targets

Every piece of code that parses untrusted input must have a fuzz target here (CLAUDE.md §5,
docs/DECISIONS.md D-25). This crate is a separate Cargo workspace (it needs nightly + libFuzzer).

| Target | Code under test | Invariants checked |
|---|---|---|
| `filetype_detect` | `av_scan::filetype::{detect, ext_mismatch}` | no panic |
| `archive_walk` | `av_scan::archive::walk_with` for zip/7z/rar4/rar5/gzip/tar/ooxml (first byte selects the kind); RAR with the worker configured as unavailable (the worker is never linked here, D-80) | no panic, total unpacked bytes ≤ budget, terminates; RAR without a worker is `Unscanned` without a signal |
| `rar_proto_decode` | `av_rar_proto` frame decoding (both directions) and the scanner's RAR client (`av_scan::archive::walk_with`) against a replayed hostile worker whose output is the input (raw, after a valid `HelloAck`, or frames generated from the input) | no panic; every frame that decodes re-encodes to the same bytes; total bytes ≤ budget, entries ≤ limit, every entry ≤ the entry limit, `Unscanned` never with entries, reasons capped, signal ids `ARCHIVE-`/`LIMIT-` once each, worker text without control/bidi characters |
| `emu_proto_decode` | `av_emu_proto` frame decoding (both directions) and the scanner's emulation client (`av_scan::emu::emulate`) against a replayed hostile worker whose output is the input (raw, after a valid `HelloAck`, or frames generated from the input; byte 0 also sets the dump and trace limits) (D-102, D-103) | no panic, terminates; every frame that decodes re-encodes to the same bytes; trace entries, dumps, dump bytes, events and the instruction count within the request's limits, no empty dump, reasons capped, never `Unscanned`, `Complete` only after an `Exited` status without budget/unsupported events, worker text without control/bidi characters |
| `emu_worker_run` | `av_emu_worker::emulate` (libmwemu inside the worker library, D-107) on arbitrary bytes as raw code or as an "image" (byte 0 selects the kind, the architecture hint and an instruction budget of 256–8,192), with tiny limits (2 s, 32 MiB, 2 dumps / 4 KiB, 8 trace entries); the init block replaces libFuzzer's abort-on-any-panic hook with a silent one because `emulate` contains libmwemu's panics on purpose (an escaping panic still aborts) | no panic escapes; instructions, trace entries, dumps and dump bytes within the limits, events ≤ 4,096 with the event-cap marker last, no empty dump; the outcome encodes through the worker's frame writer and decodes back unchanged (events, `Done` last) |
| `pe_analyze` | `av_scan::pe::analyze_pe` | no panic/abort, overlay range inside the input |
| `overlay_carve` | `av_scan::carve::{next_candidate, RegionCarver, trailing_run, trailing_run_reader}`, `av_scan::pe::{analyze_pe_layout, image_extent, mapped_image_end, recognise_installer}` (overlay carving and padding removal, D-55–D-58) | no panic; candidate offsets strictly increasing inside the window with the claimed magic present; `image_extent` in `1..=len`; in-memory and backwards-reader trailing runs equal a naive count, a scan cap stops with a lower bound; layout present exactly with the facts, overlay regions outside the image and the certificate table, section slack inside the image and outside the table, unverified certificate bytes inside the table, all carve regions ascending and disjoint; region plans hold non-empty objects of embedded kinds inside the region and terminate; the report equals `analyze_pe` |
| `engine_carve` | `av_scan::engine::Engine::scan_bytes` on a minimal PE whose overlay, section slack or certificate table is the input, or with padding behind it (byte 0 selects), small limits (8 carved objects, 2 MiB carved bytes, 64 KiB window, 4 KiB padding threshold, 256 KiB file cap) | no panic; at most 8 carved objects / 2 MiB carved bytes per file; carved children inside their parent, never duplicated; object count bounded; `hashed_bytes` ≤ size; a scan stopped by a carving cap is incomplete; D-62: identical reports with and without the dedup cache; D-84: nothing skipped without an allow list, and with a clean-hash list chosen from the input's own objects every object with `skipped_stages` has the `clean_hash` allow, a whole hash, no harmful signal, a complete status and Clean complete children, a Malicious object never skips, and the cache on/off identity includes `skipped_stages` |
| `pe_icon_extract` | `av_scan::pe::resources::main_icon` and `av_scan::icon::scan_icon` (resource walk, `GRPICONDIR` choice, DIB/PNG decode, pHash, D-76–D-78) on a whole PE or (byte 0 odd) on the input as the `.rsrc` section of a fixed minimal PE | no panic; ≤ 5 directories opened (≤ `MAX_DIRECTORIES`); the icon range inside the input and ≤ 1 MiB; a hash has the DC bit clear, ≤ 31 bits set, re-decodes and re-hashes identically; a reference equal to the hash signals exactly for non-DLL images, with evidence inside the input |
| `icon_decode` | `av_scan::icon::decode` (DIB and PNG decoders) and `av_scan::icon::phash` on raw `RT_ICON` bytes or (byte 0 odd) on a well-formed PNG frame around zlib-compressed input | no panic; decoded images ≤ 512 × 512 with exactly `w × h × 4` bytes; hash and decode deterministic, DC bit clear |
| `fuzzy_lists_parse` | `av_scan::fuzzy::FamilyList::parse` / `merge`, `av_scan::fuzzy::TlshDigest::parse` and `av_scan::icon::IconReferences::parse` / `merge` (TLSH family list and icon reference set TOML, D-75, D-78) | no panic; caps kept (entries, `max_distance` ≤ 70, fields ≤ 256 characters without control characters); unique ids; digests canonical and round-tripping; every entry matches its own digest / hash at distance 0; merging a list into itself fails and changes nothing; rejection messages printable |
| `tlsh_digest` | `av_scan::fuzzy::TlshDigest::compute` / `distance` (third-party `tlsh2` on untrusted bytes, D-75) on two parts of the input, the whole and a repeated short input | no panic; a digest only for 256 B – 32 MiB inputs, `T1` + 70 upper-case hex digits, parses back to itself, deterministic, distance 0 to itself and symmetric |
| `names_check` | `av_scan::names::check_name` | no panic on arbitrary Unicode |
| `hashdb_parse` | `av_scan::hashdb::HashDb::parse` | no panic; every parsed digest is found by `check` |
| `hashdb_v2_open` | `av_scan::hashdb::v2::HashDbV2::open`, `find`, `record`, `label` and the builder (`AVHASHDB` v2, D-72) over arbitrary bytes via `ReadAt for &[u8]`: raw images, images with a recomputed body hash, and builds from the input mutated in the header / filter / records regions (byte 0 selects) | no panic; a fresh build always validates and contains every input digest; an accepted database has strictly ascending records, finds every stored record at its index, reads every label, and answers every probe exactly like a linear scan |
| `quarantine_parse` | `av_quarantine::format` (`.q` container, plaintext metadata) and the audit-log parser | no panic on arbitrary bytes with a fixed key |
| `sig_inspect` | `av_sig::inspect_embedded`, `av_sig::to_signals`, `av_sig::signature_signals` / `signer_signals` (D-64) | no panic; `digest_match == Some(true)` implies `present`; `cert_sha256` is 64 lower-case hex or absent; per-signature digest results consistent with the combined one; with a list of the input's own thumbprints (every category) the pure path yields no `SIG-SIGNER-TRUSTED`, no Benign signal and no reputation, and Malicious only for a `revoked-malicious` thumbprint whose own signature digest matches |
| `signer_list_parse` | `av_sig::SignerList::parse` and `merge` (signer list TOML, D-64) | no panic; ≤ 10,000 entries; every entry found by its thumbprint (hex in either case); unique ids; fields ≤ 256 characters without control characters; `reason` present for `pua` / `revoked-malicious`, no `not_before` on `trusted`; merging a list into itself fails and changes nothing; rejection messages printable |
| `motw_parse` | `av_device::parse_motw` (`Zone.Identifier` content) | no panic; size caps respected; no control characters in values; only zones 0–2 are trusted; deterministic |
| `usn_parse` | `av_device::usn` (USN_RECORD_V2/V3 framing, other versions stepped over, `USN_JOURNAL_DATA`) | no panic; the iterator stops after an error and always consumes input; V2 ids fit in 64 bits |
| `dirwatch_parse` | `av_device::notify` (`FILE_NOTIFY_INFORMATION`), `av_device::volume` (storage descriptor, device-notification event data) | no panic; the iterator stops after an error and always consumes input; accepted relative names cannot escape the watched directory |
| `behavior_rules_parse` | `av_behavior::parse_rules_bytes` (behaviour rule TOML) and `av_behavior::Engine` over a fixed event stream | no panic; accepted rules satisfy the schema (`B-` id, non-empty attack / false_positives / tests, score in 1..=90, allow-list scores below the rule score); alerts carry a capped `Behavior` signal |
| `etw_decode` | `av_behavior::etw_decode` (ETW property bytes: integers, UTF-16/ANSI strings, SIDs, WBEM SIDs, IP addresses/ports, registry previews, key joins) and `av_behavior::etw::Normalizer` over a byte-coded record stream with tiny bounds | no panic; string/preview caps respected, previews printable; the normalizer never exceeds its buffer bound after a push, drains completely and counts every emitted event |
| `amsi_script` | `av_amsi::script` (streaming UTF-16LE/UTF-8 decoder, normaliser, Aho-Corasick matcher, script-rule TOML parser), `av_amsi::deobf`, `av_amsi::session` and `av_amsi::record::evaluate`/`evaluate_outcome` with the built-in pack | no panic; normalised text capped, no leading/double spaces; excerpts ≤ 256 characters without control/bidi characters; at most 16 hits; records serialise to one line; accepted rules satisfy the schema (`S-` id, non-empty attack / false_positives / tests, score in 1..=90, literal lengths); deobfuscated view capped; chunked feeding equals one call; session memory within its bounds |
| `memscan_parse` | `av_memscan::pe` (PE headers, base relocations, image-vs-disk code check) and `av_memscan::maps` (`/proc/<pid>/maps`) | no panic; at most 96 sections and 2^20 relocations; relocation offsets inside the window with widths 1–8; code-diff counts consistent; at most 64 regions with sanitised labels ≤ 260 characters; deterministic |

```sh
cargo +nightly fuzz list
cargo +nightly fuzz build
cargo +nightly fuzz run archive_walk -- -max_total_time=300 -rss_limit_mb=2048
```

## The RAR worker's own fuzz workspace

UnRAR is linked only into the permissive `av-rar-worker` program (D-80), never into this AGPL
workspace. Its targets live in a separate cargo-fuzz workspace with the worker's licence,
`crates/av-rar-worker/fuzz` (`MIT OR Apache-2.0`, depends only on `av-rar-worker`, `av-rar-proto`
and `libfuzzer-sys`):

| Target | Code under test | Invariants checked |
|---|---|---|
| `rar_worker_walk` | `av_rar_worker::walk_container` (the UnRAR wrapper through the private spool file; byte 0 drives `Stop`/`Halt` answers and the dictionary limit) | no panic, terminates; every frame encodable within the caps and in a valid order; each entry ≤ the entry limit, total ≤ the total limit, ≤ `max_entries` entries; `Unscanned` never with entries |
| `rar_worker_serve` | `av_rar_worker::serve` with an arbitrary client byte stream (optionally after a valid `Hello` + `Open`) | no panic, terminates; the output is a well-formed frame stream starting with `HelloAck`, with at most one `Done`, at the end |

```sh
cargo +nightly fuzz build --fuzz-dir crates/av-rar-worker/fuzz
cargo +nightly fuzz run --fuzz-dir crates/av-rar-worker/fuzz rar_worker_walk -- -max_total_time=300
cargo deny --manifest-path crates/av-rar-worker/fuzz/Cargo.toml --config fuzz/deny.toml check
```

Corpora and crash artifacts (`fuzz/corpus`, `fuzz/artifacts`, and the same directories under
`crates/av-rar-worker/fuzz`) are git-ignored. Never seed corpora
with real malware; use EICAR-based and synthetic inputs (`av-testkit` builders). Fuzzing runs on
Linux (cargo-fuzz is fragile on Windows MSVC). The audit skill builds all targets and smoke-runs
each one.
