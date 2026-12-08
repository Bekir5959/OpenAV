# Third-party components

Everything in this repository that comes from somewhere else: code, data, standards, tools and
ideas. First-party material (`crates/`, `simulators/`, `fuzz/` including `fuzz/fuzz_targets/`,
`rules/`, `docs/`, `.github/`, and the project's own skills
`.claude/skills/{audit,docs,c-cpp-safety}`) is original work under the project licence,
**AGPL-3.0-or-later** with the AGPL v3 §7 additional permission in
[`LICENSE-EXCEPTION`](LICENSE-EXCEPTION) (D-63; commits before the one titled
`License: relicense to AGPL-3.0-or-later` are MIT OR Apache-2.0, D-70); **no third-party source
code is copied into it**, except the three files of section 1a (constant tables and one ported
algorithm file, each keeping its own licence in its SPDX header). Licence and copyright of every file are recorded with SPDX headers and
[`REUSE.toml`](REUSE.toml); all licence texts are in [`LICENSES/`](LICENSES/), the only licence
folder (D-70; the copyright notices of the imported tooling are in `REUSE.toml` and
[`.claude/THIRD_PARTY.md`](.claude/THIRD_PARTY.md)). The project's own
crates (every `av-*` crate, `av-sim`, the `av-fuzz` package) are first-party and never appear in
the third-party tables below. Dependency licence policy and its enforcement: `deny.toml` (cargo-deny)
and `docs/DECISIONS.md` D-04 (unchanged: no GPL/AGPL/LGPL dependencies).

Last updated: 2026-11-30 (from `Cargo.lock` / `fuzz/Cargo.lock` / `crates/av-rar-worker/fuzz/Cargo.lock`; licence audit of the vendored
sources in the Cargo registry).

## 1. Native code built from source

<!-- REUSE-IgnoreStart -->

| Component | Version | Arrives via | Licence | Notes |
|---|---|---|---|---|
| **UnRAR** (C++, Alexander Roshal) | 7.1 | the `unrar_sys` 0.5.8 crate, which vendors 83 `.cpp` / 64 `.hpp` files and compiles them with the `cc` crate | **UnRAR licence** (freeware, not OSI) — full text in [`LICENSES/LicenseRef-UnRAR.txt`](LICENSES/LicenseRef-UnRAR.txt) | Used only to *read* RAR archives (D-19, D-20). The licence forbids using the source to build a RAR-compatible archiver or re-create the RAR compression algorithm; the project contains no such code (the test kit only writes uncompressed RAR5 headers). `unrar_sys` declares `MIT OR Apache-2.0` for its Rust code, which cargo-deny sees; the UnRAR licence is tracked here manually. Not patched by this project. Since D-80 it is linked only into the separate, `MIT OR Apache-2.0` program `av-rar-worker` (`docs/RAR_WORKER_PLAN.md`), which contains no AGPL crate and talks to the scanner over the `av-rar-proto` pipe protocol; no AGPL binary of the project contains UnRAR (`cargo tree -i unrar_sys`), so permission (b) of [`LICENSE-EXCEPTION`](LICENSE-EXCEPTION) (D-63) is no longer needed by anything the project builds (it stays in the text). The licence text is byte-identical to `vendor/unrar/license.txt` in the crate. The `unrar_sys` package itself ships no `LICENSE-MIT`/`LICENSE-APACHE` file for its Rust code (texts are in the upstream repository). |
| ↳ parts of UnRAR under other terms (`vendor/unrar/acknow.txt`) | 7.1 | inside `unrar_sys` | **BSD licence** (Intel Slicing-by-8 CRC32, `crc.cpp`: "Copyright (c) 2004-2006 Intel Corporation"); **public domain** (Szymon Stefanek AES `rijndael.cpp`, Steve Reid SHA-1 `sha1.cpp`, Samuel Neves BLAKE2s `blake2s*.cpp`, Dmitry Shkarin PPMII / Dmitry Subbotin range coder `model.cpp`, `suballoc.cpp`) | The Intel BSD licence requires that binary distributions reproduce its copyright notice, conditions and disclaimer in the documentation: ship `acknow.txt` (or its Intel section) with any binary that contains UnRAR (only `av-rar-worker` since D-80). All of these are GPL-compatible and covered by permission (b) as parts of "the UnRAR library". |
| Other C / asm compiled by crate build scripts | — | `wasmtime` (`src/runtime/vm/helpers.c`), `iana-time-zone-haiku` (`implementation.cc`, Haiku targets only, never built here), `cc` (compiler-probe files) | same licence as the crate (`Apache-2.0 WITH LLVM-exception`, `MIT OR Apache-2.0`) | Written by the crates' own authors; no differently licensed vendored code. `libbz2-rs-sys`, `zlib-rs`, `miniz_oxide`, `lzma-rust2`, `ppmd-rust` are Rust ports and compile no C (`libbz2-rs-sys` only ships the `bzlib.h` header, bzip2 licence). |
| **ring** (C and assembly, BoringSSL-derived) | 0.17.14 | the `ring` crate (via `rustls` ← `ureq` ← `libmwemu`), compiled by its `build.rs` with `cc` | `Apache-2.0 AND ISC` (declared; `LICENSE`, `LICENSE-BoringSSL`, `LICENSE-other-bits`; `third_party/fiat` is Apache-2.0, fiat-crypto authors) | Linked only into the AGPL program `av-emu-worker` (D-106 (d)). Dead code there: libmwemu reaches `ureq`/TLS only through its Windows-version download path, which the worker never enables (D-107 (b)). Its build script needs MSVC's tools for the Windows target, hence the `--exclude av-emu-worker` of the Linux-hosted Windows type-check (D-105 (c)). Binary distributions of `av-emu-worker` carry its licence files. |
| **libFuzzer** (C++, LLVM project) — fuzzing only | LLVM, as vendored by `libfuzzer-sys` 0.4.13 | `libfuzzer-sys` compiles 51 vendored files with `cc` | file headers: `Apache-2.0 WITH LLVM-exception`; the crate declares `(MIT OR Apache-2.0) AND NCSA` (LLVM's pre-2019 licence) | Only in the separate `fuzz/` workspace; never shipped. `NCSA` is not in the root `deny.toml` allow list; `fuzz/deny.toml` (same policy) allows it for `libfuzzer-sys` only, and `cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check` runs in CI and in the `audit` skill (D-70). |

<!-- REUSE-IgnoreEnd -->

Paragraph 2 of the UnRAR licence, quoted verbatim from
[`LICENSES/LicenseRef-UnRAR.txt`](LICENSES/LicenseRef-UnRAR.txt). Its full text has to accompany
any distribution of modified UnRAR source (this project does not modify it); the quote is marked
as an SPDX snippet under the UnRAR licence, which also records the use of that licence for
`reuse lint` now that the text exists only once in `LICENSES/` (D-70):

<!-- SPDX-SnippetBegin -->
<!-- SPDX-SnippetCopyrightText: Alexander Roshal -->
<!-- SPDX-License-Identifier: LicenseRef-UnRAR -->

> UnRAR source code may be used in any software to handle
> RAR archives without limitations free of charge, but cannot be
> used to develop RAR (WinRAR) compatible archiver and to
> re-create RAR compression algorithm, which is proprietary.
> Distribution of modified UnRAR source code in separate form
> or as a part of other software is permitted, provided that
> full text of this paragraph, starting from "UnRAR source code"
> words, is included in license, or in documentation if license
> is not available, and in source code comments of resulting package.

<!-- SPDX-SnippetEnd -->

## 1a. Third-party source files inside first-party crates (Phase 7 WP A, D-120, D-121)

<!-- REUSE-IgnoreStart -->

| File | Origin | Licence (SPDX header) | What it contains |
|---|---|---|---|
| `crates/av-ml/src/features/thrember_tables.rs` | thrember (EMBER2024, `FutureComputing4AI/EMBER2024`, `src/thrember/features.py` and `pefile_warnings.txt` at commit `0ef753e81d98bf209f71b03cd331dfc190b5b54d`), © 2025 Robert J. Joyce and the EMBER2024 authors | Apache-2.0 | The string regexes (rewritten in Rust `regex` syntax with identical match sets, changes stated in the file), the machine/subsystem/flag/data-directory lists and the 87 normalised pefile warnings. No NOTICE file upstream. |
| `crates/av-ml/src/features/pefile_tables.rs` | pefile 2024.8.26 (`erocarrera/pefile`), © 2004-2024 Ero Carrera | MIT | Section/image/DLL characteristic names in pefile's order, machine/subsystem/directory names and the `ordlookup` ordinal databases (`oleaut32`, `ws2_32`, `wsock32`; generated by `tools/ember-golden/gen_ordlookup.py`). |
| `crates/av-ml/src/features/arm_log.rs` | ARM optimized-routines (`ARM-software/optimized-routines`, `math/scalar/ha/{log,log2,log2f}{,_data}.c` at commit `b5a21653aa4e05cc2329b5dafc9c6777756f74e6`), © 2018-2026 Arm Limited | MIT (upstream: MIT OR Apache-2.0 WITH LLVM-exception) | A Rust port of `log`, `log2`, `log2f` (the algorithms glibc ships) with their tables as bit patterns (generated by `tools/ember-golden/gen_arm_log_tables.py`). |

<!-- REUSE-IgnoreEnd -->

The pefile and signify *behaviour* reproduced by `features::pe` and `features::authenticode` is a
reimplementation from their documented sources (section 6), not a copy.

## 2. Rust crates (Cargo dependencies)

Fetched by Cargo from crates.io at build time; not stored in this repository, but linked into the
binaries. Licences are as declared by each crate; where a crate offers a choice, the project uses
it under a permissive option (for `r-efi`, MIT OR Apache-2.0 — never the LGPL option). Notable
licences beyond MIT/Apache-2.0: `Apache-2.0 WITH LLVM-exception` (wasmtime/cranelift, via
`yara-x`), `BSD-3-Clause`, `Zlib`, `Unicode-3.0`, `bzip2-1.0.6` (`libbz2-rs-sys`, D-28), and
`CC0`/`Unlicense`/`0BSD` options, MPL-2.0 data inside `psl` (below), and `CDLA-Permissive-2.0`
data in `webpki-roots` (below). GPL/AGPL/LGPL-only crates
are not allowed (D-04). Every licence in the tree is compatible with distributing the combined work
under AGPL-3.0-or-later (Apache-2.0 and its LLVM exception are GPLv3-compatible; MPL-2.0 through
its secondary-licence clause — the Public Suffix List carries no "Incompatible With Secondary
Licenses" notice); no GPL-2.0-only, EPL, CDDL, SSPL, BUSL or non-commercial licence occurs.

Licence notes that cargo-deny cannot see, and exceptions it was told about:

- **`libmwemu` 1.0.2** (Apache-2.0, the emulator inside the AGPL program `av-emu-worker`, Phase
  6.5, D-98/D-99/D-105..D-107) brings: **`webpki-roots`** 0.26.11 and 1.0.12 (the Mozilla CA
  list as data, **`CDLA-Permissive-2.0`**, allowed in `deny.toml` for this reason, text in
  [`LICENSES/CDLA-Permissive-2.0.txt`](LICENSES/CDLA-Permissive-2.0.txt); §2.1 of the agreement:
  a binary distribution of `av-emu-worker` must include that text), **`ureq`**/**`rustls`**/
  **`ring`** (TLS for libmwemu's Microsoft symbol-server download, never enabled by the worker;
  `ring` compiles C/asm, section 1), **`tempdir`** 0.3.7 → **`remove_dir_all`** 0.5.3 (used only
  by libmwemu's own tests; RUSTSEC-2018-0017 and RUSTSEC-2023-0018 are ignored with a reason in
  `deny.toml` and `.cargo/audit.toml`, guarded by `crates/av-emu-worker/tests/libmwemu_guard.rs`),
  and **`chrono`** as a normal dependency (RUSTSEC-2026-0543, informational; the existing audit
  ignore now also covers a linked crate, flagged in D-106 (d)). Further notable crates through it:
  `iced-x86` (MIT, the x86 decoder; also used directly by `av-scan`, D-117), `goblin` 0.9 (MIT), `gdbstub` (MIT OR Apache-2.0, unused
  debugger stub), `minidump` (MIT), `yaxpeax-arm` (0BSD). The Windows DLLs libmwemu needs are
  never bundled (section 5). All exceptions are re-evaluated on every libmwemu version bump (exact
  pin `=1.0.2`). The `webpki-roots` licence statement, quoted from its `README.md` (links
  written out), records the use of the CDLA text for `reuse lint`:

<!-- SPDX-SnippetBegin -->
<!-- SPDX-SnippetCopyrightText: the webpki-roots authors (rustls project) -->
<!-- SPDX-License-Identifier: CDLA-Permissive-2.0 -->

> The underlying data is used via the CCADB Data Usage Terms
> (https://www.ccadb.org/rootstores/usage#ccadb-data-usage-terms) (see `LICENSE` [of the crate])

<!-- SPDX-SnippetEnd -->


- **`psl` 2.1.266** (via `yara-x`, linked into `av-cli`) declares `MIT/Apache-2.0`, but its
  generated `src/list.rs` is compiled from the **Public Suffix List**, which is **MPL-2.0**
  (https://publicsuffix.org/list/public_suffix_list.dat). MPL-2.0 §3.2: a binary distribution must
  tell recipients how to obtain the Source Code Form of the MPL-covered part (the PSL file and the
  `psl` crate source) and must not restrict their rights to it.
- **`unicode-ident`** (`Unicode-3.0` data tables) is used only by proc-macros and build-time code
  (`proc-macro2`/`syn`); it is not linked into the shipped binaries.
- **Apache-2.0 `NOTICE` files**: the only crate in either lock file that ships one is **`tlsh2`**
  1.1.0 (`Apache-2.0 OR BSD-3-Clause`, D-75; checked in the Cargo registry sources;
  `cfg_aliases` has a `NOTICES.md` with an MIT notice for code taken from `tectonic_cfg_support`,
  and it is a build-time dependency only). The project may use `tlsh2` under BSD-3-Clause, but
  reproduces its notice so that Apache-2.0 §4(d) is met either way; the binary licence bundle
  (below) must carry it. Its `NOTICE.txt`, verbatim:

  ```text
     =========================================================================
     ==  NOTICE file for use with the Apache License, Version 2.0,          ==
     ==  in this case for the Trend Locality Sensitive Hash distribution.   ==
     =========================================================================

     Trend Locality Sensitive Hash (TLSH)
     Copyright 2010-2014 Trend Micro

     This product includes software developed at
     Trend Micro (http://www.trendmicro.com/)

     Refer to the following publications for more information:

       Jonathan Oliver, Chun Cheng and Yanggui Chen,
       "TLSH - A Locality Sensitive Hash"
       4th Cybercrime and Trustworthy Computing Workshop, Sydney, November 2013
       https://github.com/trendmicro/tlsh/blob/master/TLSH_CTC_final.pdf

       Jonathan Oliver, Scott Forman and Chun Cheng,
       "Using Randomization to Attack Similarity Digests"
       Applications and Techniques in Information Security. Springer Berlin Heidelberg, 2014. 199-210.
       https://github.com/trendmicro/tlsh/blob/master/Attacking_LSH_and_Sim_Dig.pdf

       Jonathan Oliver and Jayson Pryde
       http://blog.trendmicro.com/trendlabs-security-intelligence/smart-whitelisting-using-locality-sensitive-hashing/

     SHA1 of first 242 lines of LICENSE - so that we can append NOTICE.txt to LICENSE
     $ head -n 242 LICENSE | openssl dgst -sha1
     (stdin)= 11e8757af16132dd60979eacd73a525a40ff31f0
  ```

  Re-check when dependencies change.
- **Binary distributions** must carry the licence texts and copyright notices of every linked crate
  (MIT, BSD-3-Clause — `yara-x`, `subtle` —, Zlib, bzip2-1.0.6, Apache-2.0, …), the UnRAR licence
  and `acknow.txt` (including the Intel BSD CRC32 notice; both only with the `av-rar-worker`
  program, D-80), the PSL source pointer above, and — with the `av-emu-worker` program — the
  CDLA-Permissive-2.0 text (`webpki-roots`) and `ring`'s licence files (D-106). D-20
  calls this bundle `THIRD_PARTY_LICENSES`; it does not exist yet because nothing is distributed in
  binary form (CI uploads only the SBOM and fuzz crash artifacts). Before any binary release it is
  generated (e.g. with `cargo-about`) and shipped with the binaries; the implementation is deferred
  to the first release (Phase 9/12, D-70).

"Used for": *product / build* = in the normal or build dependency graph for at least one target
platform; *tests only* = dev-dependencies. Regenerate with `cargo metadata --format-version 1` (or
`cargo deny list`) when `Cargo.lock` changes, listing only registry packages (`source` is not
`null`): workspace members and other path crates are first-party and are left out.

| Crate | Version | Licence (as declared) | Used for | Source |
|---|---|---|---|---|
| `addr2line` | 0.26.1 | Apache-2.0 OR MIT | product / build | https://github.com/gimli-rs/addr2line |
| `adler2` | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | product / build | https://github.com/oyvindln/adler2 |
| `aead` | 0.5.2 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `aes` | 0.8.4 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/block-ciphers |
| `aes` | 0.9.4 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/block-ciphers |
| `aes-gcm` | 0.10.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/AEADs |
| `ahash` | 0.8.15 | MIT OR Apache-2.0 | product / build | https://github.com/tkaitchuck/ahash |
| `aho-corasick` | 1.1.5 | Unlicense OR MIT | product / build | https://github.com/BurntSushi/aho-corasick |
| `allocator-api2` | 0.2.22 | MIT OR Apache-2.0 | product / build | https://github.com/zakarumych/allocator-api2 |
| `android_system_properties` | 0.1.6 | MIT OR Apache-2.0 | product / build | https://github.com/nical/android_system_properties |
| `annotate-snippets` | 0.12.18 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/annotate-snippets-rs |
| `anstream` | 1.0.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-cli/anstyle.git |
| `anstyle` | 1.0.14 | MIT OR Apache-2.0 | product / build | https://github.com/rust-cli/anstyle.git |
| `anstyle-parse` | 1.0.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-cli/anstyle.git |
| `anstyle-query` | 1.1.5 | MIT OR Apache-2.0 | product / build | https://github.com/rust-cli/anstyle.git |
| `anstyle-wincon` | 3.0.11 | MIT OR Apache-2.0 | product / build | https://github.com/rust-cli/anstyle.git |
| `anyhow` | 1.0.105 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/anyhow |
| `approx` | 0.5.1 | Apache-2.0 | training tool only (`av-train`, never shipped) | https://github.com/brendanzab/approx |
| `arbitrary` | 1.5.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-fuzz/arbitrary/ |
| `arraydeque` | 0.5.1 | MIT/Apache-2.0 | product / build | https://github.com/andylokandy/arraydeque — through `saphyr-parser` (D-116) |
| `arc-swap` | 1.9.5 | MIT OR Apache-2.0 | product / build | https://github.com/vorner/arc-swap |
| `arrayvec` | 0.7.9 | MIT OR Apache-2.0 | product / build | https://github.com/bluss/arrayvec |
| `ascii_tree` | 0.1.1 | MIT | product / build | https://github.com/bpressure/ascii_tree |
| `asn1-rs` | 0.7.2 | MIT OR Apache-2.0 | product / build | https://github.com/rusticata/asn1-rs.git |
| `asn1-rs-derive` | 0.6.0 | MIT OR Apache-2.0 | product / build | https://github.com/rusticata/asn1-rs.git |
| `asn1-rs-impl` | 0.2.0 | MIT/Apache-2.0 | product / build | https://github.com/rusticata/asn1-rs.git |
| `async-trait` | 0.1.92 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/async-trait |
| `authenticode` | 0.6.0 | MIT OR Apache-2.0 | product / build | https://github.com/google/authenticode-rs |
| `autocfg` | 1.5.1 | Apache-2.0 OR MIT | product / build | https://github.com/cuviper/autocfg |
| `base16ct` | 1.0.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `base64` | 0.22.1 | MIT OR Apache-2.0 | product / build | https://github.com/marshallpierce/rust-base64 |
| `base64` | 0.23.1 | MIT OR Apache-2.0 | product / build | https://github.com/marshallpierce/rust-base64 |
| `base64ct` | 1.8.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `bitcode` | 0.6.9 | MIT OR Apache-2.0 | product / build | https://github.com/SoftbearStudios/bitcode |
| `bitcode_derive` | 0.6.9 | MIT OR Apache-2.0 | product / build | https://github.com/SoftbearStudios/bitcode/ |
| `bitfield` | 0.19.5 | MIT OR Apache-2.0 | product / build | https://github.com/dzamlo/rust-bitfield |
| `bitfield-macros` | 0.19.5 | MIT OR Apache-2.0 | product / build | https://github.com/dzamlo/rust-bitfield |
| `bitflags` | 2.13.2 | MIT OR Apache-2.0 | product / build | https://github.com/bitflags/bitflags |
| `bitvec` | 1.1.1 | MIT | product / build | https://github.com/bitvecto-rs/bitvec |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `block-buffer` | 0.12.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `block-padding` | 0.4.2 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `block2` | 0.6.2 | MIT | product / build | https://github.com/madsmtm/objc2 |
| `bstr` | 1.14.0 | MIT OR Apache-2.0 | product / build | https://github.com/BurntSushi/bstr |
| `bumpalo` | 3.20.4 | MIT OR Apache-2.0 | product / build | https://github.com/fitzgen/bumpalo |
| `bytemuck` | 1.25.2 | Zlib OR Apache-2.0 OR MIT | product / build | https://github.com/Lokathor/bytemuck |
| `byteorder` | 1.5.0 | Unlicense OR MIT | product / build | https://github.com/BurntSushi/byteorder |
| `bytes` | 1.12.2 | MIT | product / build | https://github.com/tokio-rs/bytes |
| `bzip2` | 0.6.1 | MIT OR Apache-2.0 | product / build | https://github.com/trifectatechfoundation/bzip2-rs |
| `cbc` | 0.2.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/block-modes |
| `cc` | 1.12.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/cc-rs |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/cfg-if |
| `cfg_aliases` | 0.2.2 | MIT | product / build | https://github.com/katharostech/cfg_aliases |
| `chacha20` | 0.10.2 | MIT OR Apache-2.0 | training tool only (`av-train`, never shipped) | https://github.com/RustCrypto/stream-ciphers |
| `chrono` | 0.4.45 | MIT OR Apache-2.0 | product / build | https://github.com/chronotope/chrono |
| `cipher` | 0.4.4 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `cipher` | 0.5.2 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | product / build | https://github.com/clap-rs/clap |
| `clap_builder` | 4.6.10 | MIT OR Apache-2.0 | product / build | https://github.com/clap-rs/clap |
| `clap_derive` | 4.6.9 | MIT OR Apache-2.0 | product / build | https://github.com/clap-rs/clap |
| `clap_lex` | 1.1.2 | MIT OR Apache-2.0 | product / build | https://github.com/clap-rs/clap |
| `cmov` | 0.5.4 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/utils |
| `cms` | 0.2.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats/tree/master/cms |
| `cobs` | 0.3.0 | MIT OR Apache-2.0 | product / build | https://github.com/jamesmunns/cobs.rs |
| `colorchoice` | 1.0.5 | MIT OR Apache-2.0 | product / build | https://github.com/rust-cli/anstyle.git |
| `const-oid` | 0.10.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `const-oid` | 0.9.6 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats/tree/master/const-oid |
| `constant_time_eq` | 0.6.2 | CC0-1.0 OR MIT-0 OR Apache-2.0 | product / build | https://codeberg.org/cesarb/constant_time_eq |
| `core-foundation-sys` | 0.8.7 | MIT OR Apache-2.0 | product / build | https://github.com/servo/core-foundation-rs |
| `core_detect` | 1.0.0 | MIT/Apache-2.0 | product / build | https://github.com/thomcc/core_detect |
| `countme` | 3.0.1 | MIT OR Apache-2.0 | product / build | https://github.com/matklad/countme |
| `cpp_demangle` | 0.5.1 | MIT OR Apache-2.0 | product / build | https://github.com/gimli-rs/cpp_demangle |
| `cpubits` | 0.1.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `cpufeatures` | 0.3.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `cranelift-assembler-x64` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build |  |
| `cranelift-assembler-x64-meta` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build |  |
| `cranelift-bforest` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-bitset` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-meta` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-shared` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-control` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-entity` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-frontend` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-isle` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime/tree/main/cranelift/isle |
| `cranelift-native` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `cranelift-srcgen` | 0.135.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 | product / build | https://github.com/srijs/rust-crc32fast |
| `crossbeam` | 0.8.5 | MIT OR Apache-2.0 | product / build | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-channel` | 0.5.17 | MIT OR Apache-2.0 | product / build | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-deque` | 0.8.8 | MIT OR Apache-2.0 | product / build | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-epoch` | 0.9.21 | MIT OR Apache-2.0 | product / build | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-queue` | 0.3.14 | MIT OR Apache-2.0 | product / build | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-utils` | 0.8.23 | MIT OR Apache-2.0 | product / build | https://github.com/crossbeam-rs/crossbeam |
| `crunchy` | 0.2.4 | MIT | product / build | https://github.com/eira-fransham/crunchy |
| `crypto-bigint` | 0.7.11 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/crypto-bigint |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `crypto-primes` | 0.7.2 | Apache-2.0 OR MIT | product / build | https://github.com/entropyxyz/crypto-primes |
| `csv` | 1.4.0 | Unlicense/MIT | product / build | https://github.com/BurntSushi/rust-csv |
| `csv-core` | 0.1.13 | Unlicense/MIT | product / build | https://github.com/BurntSushi/rust-csv |
| `ctr` | 0.9.2 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/block-modes |
| `ctrlc` | 3.5.3 | MIT/Apache-2.0 | product / build | https://github.com/Detegr/rust-ctrlc.git |
| `ctutils` | 0.4.8 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/utils |
| `curve25519-dalek` | 5.1.0 | BSD-3-Clause | product / build | https://github.com/dalek-cryptography/curve25519-dalek — through `ed25519-dalek` (Phase 9 WP B, D-163) |
| `curve25519-dalek-derive` | 0.1.1 | MIT/Apache-2.0 | product / build | https://github.com/dalek-cryptography/curve25519-dalek |
| `daachorse` | 5.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/daac-tools/daachorse |
| `darling` | 0.24.1 | MIT | product / build | https://github.com/TedDriggs/darling |
| `darling_core` | 0.24.1 | MIT | product / build | https://github.com/TedDriggs/darling |
| `darling_macro` | 0.24.1 | MIT | product / build | https://github.com/TedDriggs/darling |
| `data-encoding` | 2.11.1 | MIT | product / build | https://github.com/ia0/data-encoding |
| `debugid` | 0.8.0 | Apache-2.0 | product / build | https://github.com/getsentry/rust-debugid |
| `der` | 0.7.10 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats/tree/master/der |
| `der` | 0.8.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `der-parser` | 10.0.0 | MIT OR Apache-2.0 | product / build | https://github.com/rusticata/der-parser.git |
| `der_derive` | 0.7.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats/tree/master/der/derive |
| `deranged` | 0.5.9 | MIT OR Apache-2.0 | product / build | https://github.com/jhpratt/deranged |
| `des` | 0.8.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/block-ciphers |
| `digest` | 0.10.7 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `digest` | 0.11.3 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `dispatch2` | 0.3.1 | Zlib OR Apache-2.0 OR MIT | product / build | https://github.com/madsmtm/objc2 |
| `displaydoc` | 0.2.7 | MIT OR Apache-2.0 | product / build | https://github.com/yaahc/displaydoc |
| `dsa` | 0.7.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/signatures |
| `dunce` | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 | product / build | https://gitlab.com/kornelski/dunce |
| `ecdsa` | 0.17.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/signatures |
| `ed25519` | 3.0.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/signatures |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause | product / build | https://github.com/dalek-cryptography/curve25519-dalek — update manifest signatures, `verify_strict` (`av-update`, Phase 9 WP B, D-163) |
| `either` | 1.19.0 | MIT OR Apache-2.0 | product / build | https://github.com/rayon-rs/either |
| `elliptic-curve` | 0.14.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/traits |
| `embedded-io` | 0.4.0 | MIT OR Apache-2.0 | product / build | https://github.com/embassy-rs/embedded-io |
| `embedded-io` | 0.6.1 | MIT OR Apache-2.0 | product / build | https://github.com/rust-embedded/embedded-hal |
| `encoding_rs` | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause | product / build | https://github.com/hsivonen/encoding_rs |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT | product / build | https://github.com/indexmap-rs/equivalent |
| `errno` | 0.3.15 | MIT OR Apache-2.0 | product / build | https://github.com/lambda-fairy/rust-errno |
| `fast_log` | 1.7.10 | MIT | product / build | https://github.com/rbatis/fast_log |
| `fastdate` | 0.3.36 | Apache-2.0 | product / build | https://github.com/rbatis/fastdate |
| `fastrand` | 2.5.0 | Apache-2.0 OR MIT | product / build | https://github.com/smol-rs/fastrand |
| `ff` | 0.14.0 | MIT/Apache-2.0 | product / build | https://github.com/zkcrypto/ff |
| `fiat-crypto` | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause | product / build | https://github.com/mit-plv/fiat-crypto |
| `filetime` | 0.2.30 | MIT/Apache-2.0 | product / build | https://github.com/alexcrichton/filetime |
| `find-msvc-tools` | 0.1.16 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/cc-rs |
| `flagset` | 0.4.7 | Apache-2.0 | product / build | https://github.com/enarx/flagset |
| `flate2` | 1.1.11 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/flate2-rs |
| `fnv` | 1.0.7 | Apache-2.0 / MIT | product / build | https://github.com/servo/rust-fnv |
| `foldhash` | 0.2.0 | Zlib | product / build | https://github.com/orlp/foldhash |
| `form_urlencoded` | 1.2.3 | MIT OR Apache-2.0 | product / build | https://github.com/servo/rust-url |
| `fuchsia-cprng` | 0.1.1 | file: LICENSE | product / build | https://fuchsia.googlesource.com/fuchsia/+/master/garnet/public/rust/fuchsia-cprng |
| `funty` | 2.0.0 | MIT | product / build | https://github.com/myrrlyn/funty |
| `futures` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `futures-channel` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `futures-executor` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `futures-io` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `futures-sink` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `futures-task` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `futures-util` | 0.3.34 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/futures-rs |
| `gdbstub` | 0.7.10 | MIT OR Apache-2.0 | product / build | https://github.com/daniel5151/gdbstub |
| `gdbstub_arch` | 0.3.3 | MIT OR Apache-2.0 | product / build | https://github.com/daniel5151/gdbstub |
| `generic-array` | 0.14.7 | MIT | product / build | https://github.com/fizyk20/generic-array.git |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 | product / build | https://github.com/rust-random/getrandom |
| `getrandom` | 0.3.4 | MIT OR Apache-2.0 | product / build | https://github.com/rust-random/getrandom |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 | product / build | https://github.com/rust-random/getrandom |
| `ghash` | 0.5.1 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/universal-hashes |
| `gimli` | 0.33.0 | MIT OR Apache-2.0 | product / build | https://github.com/gimli-rs/gimli |
| `gimli` | 0.34.0 | MIT OR Apache-2.0 | product / build | https://github.com/gimli-rs/gimli |
| `glam` | 0.34.3 | MIT OR Apache-2.0 | product / build | https://github.com/bitshifter/glam-rs |
| `globset` | 0.4.22 | Unlicense OR MIT | product / build | https://github.com/BurntSushi/ripgrep/tree/master/crates/globset |
| `globwalk` | 0.9.1 | MIT | product / build | https://github.com/gilnaa/globwalk |
| `goblin` | 0.9.3 | MIT | product / build | https://github.com/m4b/goblin |
| `goblin` | 0.10.7 | MIT | product / build | https://github.com/m4b/goblin |
| `group` | 0.14.0 | MIT/Apache-2.0 | product / build | https://github.com/zkcrypto/group |
| `hashbrown` | 0.14.5 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/hashbrown |
| `hashbrown` | 0.16.1 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/hashbrown |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/hashbrown |
| `heck` | 0.5.0 | MIT OR Apache-2.0 | product / build | https://github.com/withoutboats/heck |
| `hex` | 0.4.3 | MIT OR Apache-2.0 | product / build | https://github.com/KokaKiwi/rust-hex |
| `hkdf` | 0.12.4 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/KDFs/ |
| `hmac` | 0.12.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/MACs |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/MACs |
| `home` | 0.5.12 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/cargo |
| `hybrid-array` | 0.4.15 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/hybrid-array |
| `iana-time-zone` | 0.1.65 | MIT OR Apache-2.0 | product / build | https://github.com/strawlab/iana-time-zone |
| `iana-time-zone-haiku` | 0.1.2 | MIT OR Apache-2.0 | product / build | https://github.com/strawlab/iana-time-zone |
| `iced-x86` | 1.22.0 | MIT | product / build | https://github.com/icedland/iced — the x86 decoder of libmwemu (`av-emu-worker`), and since Phase 6.5 WP E a direct dependency of `av-scan` with only the `std` and `decoder` features: the bounded linear sweep of the file-infector candidate finder (`av-scan::pe::infector`, D-117) |
| `icu_collections` | 2.4.0 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | 2.4.0 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | 2.4.0 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | 2.4.0 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `icu_properties` | 2.4.0 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | 2.4.0 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `icu_provider` | 2.4.0 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `id-arena` | 2.3.0 | MIT/Apache-2.0 | product / build | https://github.com/fitzgen/id-arena |
| `ident_case` | 1.0.1 | MIT/Apache-2.0 | product / build | https://github.com/TedDriggs/ident_case |
| `idna` | 1.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/servo/rust-url/ |
| `idna_adapter` | 1.2.2 | Apache-2.0 OR MIT | product / build | https://github.com/hsivonen/idna_adapter |
| `ignore` | 0.4.35 | Unlicense OR MIT | product / build | https://github.com/BurntSushi/ripgrep/tree/master/crates/ignore |
| `indexmap` | 2.14.2 | Apache-2.0 OR MIT | product / build | https://github.com/indexmap-rs/indexmap |
| `inout` | 0.1.4 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `inout` | 0.2.6 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `intaglio` | 1.15.1 | Apache-2.0 OR MIT | product / build | https://github.com/artichoke/intaglio |
| `inventory` | 0.3.25 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/inventory |
| `ipnet` | 2.12.2 | MIT OR Apache-2.0 | product / build | https://github.com/krisprice/ipnet |
| `is_terminal_polyfill` | 1.70.2 | MIT OR Apache-2.0 | product / build | https://github.com/polyfill-rs/is_terminal_polyfill |
| `itertools` | 0.14.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-itertools/itertools |
| `itertools` | 0.15.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-itertools/itertools |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/itoa |
| `js-sys` | 0.3.107 | MIT OR Apache-2.0 | product / build | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys |
| `lazy_static` | 1.5.1 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang-nursery/lazy-static.rs |
| `leb128fmt` | 0.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/bluk/leb128fmt |
| `libbz2-rs-sys` | 0.2.7 | bzip2-1.0.6 | product / build | https://github.com/trifectatechfoundation/libbzip2-rs |
| `libc` | 0.2.191 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/libc |
| `libm` | 0.2.16 | MIT | product / build | https://github.com/rust-lang/compiler-builtins — also a direct dependency of `av-ml` (correctly rounded `fma` for the ported `log` functions, D-121) |
| `libmwemu` | 1.0.2 | Apache-2.0 | product / build | https://github.com/mwemuorg/mwemu/tree/main/crates/libmwemu — the emulator, linked only into `av-emu-worker`; exact pin, never `winver`/download/ISO APIs (D-105..D-107) |
| `linux-raw-sys` | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/sunfishcode/linux-raw-sys |
| `linux-raw-sys` | 0.4.15 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/sunfishcode/linux-raw-sys |
| `litemap` | 0.8.3 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `lock_api` | 0.4.14 | MIT OR Apache-2.0 | product / build | https://github.com/Amanieu/parking_lot |
| `log` | 0.4.35 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/log |
| `logos` | 0.16.1 | MIT OR Apache-2.0 | product / build | https://github.com/maciejhirsz/logos |
| `logos-codegen` | 0.16.1 | MIT OR Apache-2.0 | product / build | https://github.com/maciejhirsz/logos |
| `logos-derive` | 0.16.1 | MIT OR Apache-2.0 | product / build | https://github.com/maciejhirsz/logos |
| `lzma-rust2` | 0.25.0 | Apache-2.0 | product / build | https://github.com/hasenbanck/lzma-rust2/ |
| `lzma-rust2` | 0.26.0 | Apache-2.0 | product / build | https://github.com/hasenbanck/lzma-rust2/ |
| `mach2` | 0.6.0 | BSD-2-Clause OR MIT OR Apache-2.0 | product / build | https://github.com/JohnTitor/mach2 |
| `managed` | 0.8.0 | 0BSD | product / build | https://github.com/m-labs/rust-managed.git |
| `md-5` | 0.11.0 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/hashes |
| `md2` | 0.11.0 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/hashes |
| `md5` | 0.7.0 | Apache-2.0/MIT | product / build | https://github.com/stainless-steel/md5 |
| `memchr` | 2.8.3 | Unlicense OR MIT | product / build | https://github.com/BurntSushi/memchr |
| `memfd` | 0.6.6 | MIT OR Apache-2.0 | product / build | https://github.com/lucab/memfd-rs |
| `memmap2` | 0.9.12 | MIT OR Apache-2.0 | product / build | https://github.com/RazrFalcon/memmap2-rs |
| `memoffset` | 0.9.1 | MIT | product / build | https://github.com/Gilnaa/memoffset |
| `minidump` | 0.26.1 | MIT | product / build | https://github.com/rust-minidump/rust-minidump |
| `minidump-common` | 0.26.1 | MIT | product / build | https://github.com/rust-minidump/rust-minidump |
| `minimal-lexical` | 0.2.1 | MIT/Apache-2.0 | product / build | https://github.com/Alexhuszagh/minimal-lexical |
| `miniz_oxide` | 0.9.1 | MIT OR Zlib OR Apache-2.0 | product / build | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `multiversion_no_op` | 1.0.0 | Apache-2.0 OR MIT | product / build | https://github.com/hsivonen/multiversion_no_op |
| `nix` | 0.32.0 | MIT | product / build | https://github.com/nix-rust/nix |
| `nohash-hasher` | 0.2.0 | Apache-2.0 OR MIT | product / build | https://github.com/paritytech/nohash-hasher |
| `nom` | 7.1.3 | MIT | product / build | https://github.com/Geal/nom |
| `nom` | 8.0.0 | MIT | product / build | https://github.com/rust-bakery/nom |
| `ntapi` | 0.4.3 | Apache-2.0 OR MIT | training tool only (`av-train`, never shipped) | https://github.com/MSxDOS/ntapi |
| `num-bigint` | 0.4.8 | MIT OR Apache-2.0 | product / build | https://github.com/rust-num/num-bigint |
| `num-conv` | 0.2.2 | MIT OR Apache-2.0 | product / build | https://github.com/jhpratt/num-conv |
| `num-derive` | 0.4.2 | MIT OR Apache-2.0 | product / build | https://github.com/rust-num/num-derive |
| `num-derive` | 0.5.1 | MIT OR Apache-2.0 | product / build | https://github.com/rust-num/num-derive |
| `num-integer` | 0.1.47 | MIT OR Apache-2.0 | product / build | https://github.com/rust-num/num-integer |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 | product / build | https://github.com/rust-num/num-traits |
| `objc2` | 0.6.5 | MIT | product / build | https://github.com/madsmtm/objc2 |
| `objc2-core-foundation` | 0.3.2 | Zlib OR Apache-2.0 OR MIT | training tool only (`av-train`, never shipped) | https://github.com/madsmtm/objc2 |
| `objc2-encode` | 4.1.0 | MIT | product / build | https://github.com/madsmtm/objc2 |
| `objc2-io-kit` | 0.3.2 | Zlib OR Apache-2.0 OR MIT | training tool only (`av-train`, never shipped) | https://github.com/madsmtm/objc2 |
| `object` | 0.39.1 | Apache-2.0 OR MIT | product / build | https://github.com/gimli-rs/object |
| `oid-registry` | 0.8.1 | MIT OR Apache-2.0 | product / build | https://github.com/rusticata/oid-registry.git |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 | product / build | https://github.com/matklad/once_cell |
| `once_cell_polyfill` | 1.70.2 | MIT OR Apache-2.0 | product / build | https://github.com/polyfill-rs/once_cell_polyfill |
| `opaque-debug` | 0.3.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/utils |
| `p256` | 0.14.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/elliptic-curves |
| `p384` | 0.14.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/elliptic-curves |
| `parking_lot` | 0.12.5 | MIT OR Apache-2.0 | product / build | https://github.com/Amanieu/parking_lot |
| `parking_lot_core` | 0.9.12 | MIT OR Apache-2.0 | product / build | https://github.com/Amanieu/parking_lot |
| `pastey` | 0.2.3 | MIT OR Apache-2.0 | product / build | https://github.com/as1100k/pastey |
| `pbkdf2` | 0.12.2 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/password-hashes/tree/master/pbkdf2 |
| `pbkdf2` | 0.13.0 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/password-hashes |
| `pem-rfc7468` | 0.7.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats/tree/master/pem-rfc7468 |
| `pem-rfc7468` | 1.0.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 | product / build | https://github.com/servo/rust-url/ |
| `perpetual` | 2.5.0 | Apache-2.0 | training tool only (`av-train`, never shipped) | https://github.com/perpetual-ml/perpetual — gradient-boosted trees for `av-train` (D-125); exact pin, its unused nightly feature gate is accepted through `RUSTC_BOOTSTRAP=perpetual` (`.cargo/config.toml`) |
| `pin-project-lite` | 0.2.18 | Apache-2.0 OR MIT | product / build | https://github.com/taiki-e/pin-project-lite |
| `pkcs1` | 0.8.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `pkcs8` | 0.11.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `plain` | 0.2.3 | MIT/Apache-2.0 | product / build | https://github.com/randomites/plain |
| `polyval` | 0.6.2 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/universal-hashes |
| `postcard` | 1.2.0 | MIT OR Apache-2.0 | product / build | https://github.com/jamesmunns/postcard |
| `potential_utf` | 0.1.6 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `powerfmt` | 0.2.1 | MIT OR Apache-2.0 | product / build | https://github.com/jhpratt/powerfmt |
| `ppmd-rust` | 1.5.2 | CC0-1.0 OR MIT-0 | product / build | https://github.com/hasenbanck/ppmd-rust |
| `ppv-lite86` | 0.2.21 | MIT OR Apache-2.0 | product / build | https://github.com/cryptocorrosion/cryptocorrosion |
| `primefield` | 0.14.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/elliptic-curves |
| `primeorder` | 0.14.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/elliptic-curves |
| `proc-canonicalize` | 0.1.3 | MIT OR Apache-2.0 | product / build | https://github.com/DK26/proc-canonicalize-rs |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/proc-macro2 |
| `procfs-core` | 0.17.0 | MIT OR Apache-2.0 | product / build | https://github.com/eminence/procfs |
| `prost` | 0.13.5 | Apache-2.0 | product / build | https://github.com/tokio-rs/prost |
| `prost-derive` | 0.13.5 | Apache-2.0 | product / build | https://github.com/tokio-rs/prost |
| `protobuf` | 3.7.2 | MIT | product / build | https://github.com/stepancheg/rust-protobuf/ |
| `protobuf-codegen` | 3.7.2 | MIT | product / build | https://github.com/stepancheg/rust-protobuf/ |
| `protobuf-parse` | 3.7.2 | MIT | product / build | https://github.com/stepancheg/rust-protobuf/tree/master/protobuf-parse/ |
| `protobuf-support` | 3.7.2 | MIT | product / build | https://github.com/stepancheg/rust-protobuf/ |
| `psl` | 2.1.266 | MIT/Apache-2.0 | product / build | https://github.com/addr-rs/psl |
| `psl-types` | 2.0.11 | MIT/Apache-2.0 | product / build | https://github.com/addr-rs/psl-types |
| `pulley-interpreter` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime/tree/main/pulley |
| `pulley-macros` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime/tree/main/pulley/macros |
| `quote` | 1.0.47 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/quote |
| `r-efi` | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | product / build | https://github.com/r-efi/r-efi |
| `r-efi` | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | product / build | https://github.com/r-efi/r-efi |
| `radium` | 0.7.0 | MIT | product / build | https://github.com/bitvecto-rs/radium |
| `rand` | 0.4.6 | MIT/Apache-2.0 | product / build | https://github.com/rust-lang-nursery/rand |
| `rand` | 0.9.5 | MIT OR Apache-2.0 | product / build | https://github.com/rust-random/rand |
| `rand` | 0.10.4 | MIT OR Apache-2.0 | training tool only (`av-train`, never shipped) | https://github.com/rust-random/rand |
| `rand_chacha` | 0.9.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-random/rand |
| `rand_core` | 0.3.2 | MIT/Apache-2.0 | product / build | https://github.com/rust-random/rand |
| `rand_core` | 0.4.3 | MIT/Apache-2.0 | product / build | https://github.com/rust-random/rand |
| `rand_core` | 0.9.5 | MIT OR Apache-2.0 | product / build | https://github.com/rust-random/rand |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 | product / build | https://github.com/rust-random/rand_core |
| `range-map` | 0.2.0 | MIT/Apache-2.0 | product / build | http://github.com/jneem/range-map |
| `rayon` | 1.12.0 | MIT OR Apache-2.0 | training tool only (`av-train`, never shipped) | https://github.com/rayon-rs/rayon |
| `rayon-core` | 1.13.0 | MIT OR Apache-2.0 | training tool only (`av-train`, never shipped) | https://github.com/rayon-rs/rayon |
| `rdrand` | 0.4.0 | ISC | product / build | https://github.com/nagisa/rust_rdrand/ |
| `redox_syscall` | 0.5.18 | MIT | product / build | https://gitlab.redox-os.org/redox-os/syscall |
| `regalloc2` | 0.15.3 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/regalloc2 |
| `regex` | 1.13.2 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/regex — also a direct dependency of `av-scan` (capa regex features, linear time, D-114) and of `av-ml` (thrember's string regexes, D-120) |
| `regex-automata` | 0.4.19 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/regex |
| `regex-syntax` | 0.8.12 | MIT OR Apache-2.0 | product / build | https://github.com/rust-lang/regex |
| `remove_dir_all` | 0.5.3 | MIT/Apache-2.0 | product / build | https://github.com/XAMPPRocky/remove_dir_all.git — via `tempdir` only; RUSTSEC-2023-0018 ignored with a reason (D-105, D-106) |
| `rfc6979` | 0.6.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/signatures |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | product / build | https://github.com/briansmith/ring |
| `rowan` | 0.17.0 | MIT OR Apache-2.0 | product / build | https://github.com/rust-analyzer/rowan |
| `roxmltree` | 0.21.2 | MIT OR Apache-2.0 | product / build | https://github.com/RazrFalcon/roxmltree |
| `rs-header` | 0.1.4 | Apache-2.0 | product / build | https://github.com/mwemuorg/rs-header |
| `rsa` | 0.10.0 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/RSA |
| `rustc-demangle` | 0.1.28 | MIT/Apache-2.0 | product / build | https://github.com/rust-lang/rustc-demangle |
| `rustc-hash` | 1.1.0 | Apache-2.0/MIT | product / build | https://github.com/rust-lang-nursery/rustc-hash |
| `rustc-hash` | 2.1.3 | Apache-2.0 OR MIT | product / build | https://github.com/rust-lang/rustc-hash |
| `rustc_version` | 0.4.1 | MIT OR Apache-2.0 | product / build | https://github.com/djc/rustc-version-rs |
| `rusticata-macros` | 4.1.0 | MIT/Apache-2.0 | product / build | https://github.com/rusticata/rusticata-macros.git |
| `rustix` | 0.38.44 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/rustix |
| `rustix` | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/rustix |
| `rustls` | 0.23.46 | Apache-2.0 OR ISC OR MIT | product / build | https://github.com/rustls/rustls |
| `rustls-pki-types` | 1.16.0 | MIT OR Apache-2.0 | product / build | https://github.com/rustls/pki-types |
| `rustls-webpki` | 0.103.17 | ISC | product / build | https://github.com/rustls/webpki |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/rustversion |
| `ryu` | 1.0.23 | Apache-2.0 OR BSL-1.0 | product / build | https://github.com/dtolnay/ryu |
| `saphyr-parser` | 0.4.1 | MIT OR Apache-2.0 | product / build | https://github.com/saphyr-rs/saphyr — pure-Rust YAML 1.2 event parser for the capa rule files (`av-scan::capa`); the document tree, its limits and the YAML 1.1 scalar resolution are first-party (D-116) |
| `same-file` | 1.0.6 | Unlicense/MIT | product / build | https://github.com/BurntSushi/same-file |
| `scan_fmt` | 0.2.6 | MIT | product / build | https://github.com/wlentz/scan_fmt |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 | product / build | https://github.com/bluss/scopeguard |
| `scroll` | 0.12.0 | MIT | product / build | https://github.com/m4b/scroll |
| `scroll` | 0.13.0 | MIT | product / build | https://github.com/m4b/scroll |
| `scroll_derive` | 0.12.1 | MIT | product / build | https://github.com/m4b/scroll |
| `scroll_derive` | 0.13.2 | MIT | product / build | https://github.com/m4b/scroll |
| `sec1` | 0.8.1 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `semver` | 1.0.28 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/semver |
| `serde` | 1.0.229 | MIT OR Apache-2.0 | product / build | https://github.com/serde-rs/serde |
| `serde_arrays` | 0.2.0 | MIT OR Apache-2.0 | product / build | https://github.com/Kromey/serde_arrays |
| `serde_core` | 1.0.229 | MIT OR Apache-2.0 | product / build | https://github.com/serde-rs/serde |
| `serde_derive` | 1.0.229 | MIT OR Apache-2.0 | product / build | https://github.com/serde-rs/serde |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 | product / build | https://github.com/serde-rs/json — `float_roundtrip` enabled by `av-ml` (EMBER2024 raw-feature JSON, D-121) |
| `serde_spanned` | 1.1.3 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `serdect` | 0.4.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `serial_test` | 3.5.0 | MIT | product / build | https://github.com/palfrey/serial_test/ |
| `serial_test_derive` | 3.5.0 | MIT | product / build | https://github.com/palfrey/serial_test/ |
| `sevenz-rust2` | 0.27.0 | Apache-2.0 | product / build | https://github.com/hasenbanck/sevenz-rust |
| `sha1` | 0.10.7 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/hashes |
| `sha1` | 0.11.0 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/hashes |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/hashes |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/hashes — also `av-ml` (the raw features' `sha256`) |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 | product / build | https://github.com/comex/rust-shlex |
| `signature` | 3.0.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/traits |
| `simd-adler32` | 0.3.10 | MIT | product / build | https://github.com/mcountryman/simd-adler32 |
| `simd_cesu8` | 1.2.0 | Apache-2.0 OR MIT | product / build | https://github.com/seancroach/simd_cesu8 |
| `simdutf8` | 0.1.5 | MIT OR Apache-2.0 | product / build | https://github.com/rusticstuff/simdutf8 |
| `slab` | 0.4.12 | MIT | product / build | https://github.com/tokio-rs/slab |
| `smallvec` | 1.16.6 | MIT OR Apache-2.0 | product / build | https://github.com/smallvec/smallvec |
| `smart-default` | 0.7.1 | MIT | product / build | https://github.com/idanarye/rust-smart-default |
| `soft-canonicalize` | 0.5.6 | MIT OR Apache-2.0 | product / build | https://github.com/DK26/soft-canonicalize-rs |
| `spki` | 0.7.3 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats/tree/master/spki |
| `spki` | 0.8.1 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 | product / build | https://github.com/storyyeller/stable_deref_trait |
| `static_assertions` | 1.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/nvzqz/static-assertions-rs |
| `strsim` | 0.11.1 | MIT | product / build | https://github.com/rapidfuzz/strsim-rs |
| `strum_macros` | 0.28.0 | MIT | product / build | https://github.com/Peternator7/strum |
| `subtle` | 2.6.1 | BSD-3-Clause | product / build | https://github.com/dalek-cryptography/subtle |
| `syn` | 2.0.119 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/syn |
| `syn` | 3.0.10 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/syn |
| `synstructure` | 0.13.2 | MIT | product / build | https://github.com/mystor/synstructure |
| `synstructure` | 0.14.0 | MIT | product / build | https://github.com/mystor/synstructure |
| `sysinfo` | 0.38.4 | MIT | training tool only (`av-train`, never shipped) | https://github.com/GuillaumeGomez/sysinfo |
| `tap` | 1.0.1 | MIT | product / build | https://github.com/myrrlyn/tap |
| `tar` | 0.4.46 | MIT OR Apache-2.0 | product / build | https://github.com/composefs/tar-rs |
| `target-lexicon` | 0.13.6 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/target-lexicon |
| `tempdir` | 0.3.7 | MIT/Apache-2.0 | product / build | https://github.com/rust-lang/tempdir — used only by libmwemu's own tests; RUSTSEC-2018-0017 ignored with a reason (D-105, D-106) |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | product / build | https://github.com/Stebalien/tempfile |
| `termcolor` | 1.4.1 | Unlicense OR MIT | product / build | https://github.com/BurntSushi/termcolor |
| `text-size` | 1.1.1 | MIT OR Apache-2.0 | product / build | https://github.com/rust-analyzer/text-size |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/thiserror |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | 2.0.21 | MIT OR Apache-2.0 | product / build | https://github.com/dtolnay/thiserror |
| `time` | 0.3.55 | MIT OR Apache-2.0 | product / build | https://github.com/time-rs/time |
| `time-core` | 0.1.9 | MIT OR Apache-2.0 | product / build | https://github.com/time-rs/time |
| `time-macros` | 0.2.32 | MIT OR Apache-2.0 | product / build | https://github.com/time-rs/time |
| `tinystr` | 0.8.5 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `tinyzip` | 0.4.0 | MIT | product / build | https://github.com/lovasoa/tinyzip |
| `tlsh2` | 1.1.0 | Apache-2.0 OR BSD-3-Clause | product / build | https://github.com/vthib/tlsh — TLSH fuzzy hashing of PE objects (`av-scan::fuzzy`, feature `diff`, D-75); no dependencies, `#![deny(unsafe_code)]`; ships the Trend Micro `NOTICE.txt` reproduced above |
| `toml` | 1.2.3 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `toml` | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `toml_datetime` | 1.1.3 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `toml_datetime` | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `toml_parser` | 1.1.7 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `toml_parser` | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `toml_writer` | 1.2.0 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `toml_writer` | 1.2.0+spec-1.1.0 | MIT OR Apache-2.0 | product / build | https://github.com/toml-rs/toml |
| `tracing` | 0.1.44 | MIT | product / build | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | 0.1.31 | MIT | product / build | https://github.com/tokio-rs/tracing |
| `tracing-core` | 0.1.36 | MIT | product / build | https://github.com/tokio-rs/tracing |
| `typed-path` | 0.13.0 | MIT OR Apache-2.0 | product / build | https://github.com/chipsenkbeil/typed-path |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 | product / build | https://github.com/paholg/typenum |
| `uint` | 0.10.2 | MIT OR Apache-2.0 | product / build | https://github.com/paritytech/parity-common |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | product / build | https://github.com/dtolnay/unicode-ident |
| `unicode-width` | 0.2.3 | MIT OR Apache-2.0 | product / build | https://github.com/unicode-rs/unicode-width |
| `universal-hash` | 0.5.1 | MIT OR Apache-2.0 | product / build | https://github.com/RustCrypto/traits |
| `unrar_sys` | 0.5.8 | MIT OR Apache-2.0 | product / build | https://github.com/muja/unrar.rs |
| `untrusted` | 0.9.0 | ISC | product / build | https://github.com/briansmith/untrusted |
| `ureq` | 2.12.1 | MIT OR Apache-2.0 | product / build | https://github.com/algesten/ureq |
| `url` | 2.5.9 | MIT OR Apache-2.0 | product / build | https://github.com/servo/rust-url |
| `utf8_iter` | 1.1.0 | Apache-2.0 OR MIT | product / build | https://github.com/hsivonen/utf8_iter |
| `utf8parse` | 0.2.2 | Apache-2.0 OR MIT | product / build | https://github.com/alacritty/vte |
| `utf_types` | 1.0.0 | Apache-2.0 OR MIT | product / build | https://github.com/hsivonen/utf_types |
| `uuid` | 1.29.3 | Apache-2.0 OR MIT | product / build | https://github.com/uuid-rs/uuid |
| `version_check` | 0.9.5 | MIT/Apache-2.0 | product / build | https://github.com/SergioBenitez/version_check |
| `walkdir` | 2.5.1 | Unlicense/MIT | product / build | https://github.com/BurntSushi/walkdir |
| `walrus` | 0.29.0 | MIT/Apache-2.0 | product / build | https://github.com/rustwasm/walrus |
| `walrus-macro` | 0.26.1 | MIT/Apache-2.0 | product / build | https://github.com/rustwasm/walrus/tree/crates/macro |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wasi |
| `wasip2` | 1.0.4+wasi-0.2.12 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wasi-rs |
| `wasm-bindgen` | 0.2.130 | MIT OR Apache-2.0 | product / build | https://github.com/wasm-bindgen/wasm-bindgen |
| `wasm-bindgen-macro` | 0.2.130 | MIT OR Apache-2.0 | product / build | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro |
| `wasm-bindgen-macro-support` | 0.2.130 | MIT OR Apache-2.0 | product / build | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| `wasm-bindgen-shared` | 0.2.130 | MIT OR Apache-2.0 | product / build | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared |
| `wasm-encoder` | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder |
| `wasm-encoder` | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder |
| `wasmparser` | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| `wasmparser` | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| `wasmprinter` | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmprinter |
| `wasmtime` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-environ` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-component-util` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-core` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build |  |
| `wasmtime-internal-cranelift` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-fiber` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-jit-debug` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-jit-icache-coherence` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-unwinder` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-versioned-export-macros` | 48.0.11 | Apache-2.0 WITH LLVM-exception | product / build | https://github.com/bytecodealliance/wasmtime |
| `webpki-roots` | 0.26.11 | CDLA-Permissive-2.0 | product / build | https://github.com/rustls/webpki-roots — data; only through libmwemu's unused download path (D-106) |
| `webpki-roots` | 1.0.12 | CDLA-Permissive-2.0 | product / build | https://github.com/rustls/webpki-roots — data; only through libmwemu's unused download path (D-106) |
| `which` | 4.4.2 | MIT | product / build | https://github.com/harryfei/which-rs.git |
| `winapi` | 0.3.9 | MIT/Apache-2.0 | product / build | https://github.com/retep998/winapi-rs |
| `winapi-i686-pc-windows-gnu` | 0.4.0 | MIT/Apache-2.0 | product / build | https://github.com/retep998/winapi-rs |
| `winapi-util` | 0.1.11 | Unlicense OR MIT | product / build | https://github.com/BurntSushi/winapi-util |
| `winapi-x86_64-pc-windows-gnu` | 0.4.0 | MIT/Apache-2.0 | product / build | https://github.com/retep998/winapi-rs |
| `windows` | 0.62.2 | MIT OR Apache-2.0 | product / build (Windows only: `av-ransom` WMI queries, D-148; shadow-copy listing, D-153) and training tool (`av-train`) | https://github.com/microsoft/windows-rs |
| `windows-collections` | 0.3.2 | MIT OR Apache-2.0 | product / build (Windows only: `av-ransom` WMI queries, D-148; shadow-copy listing, D-153) and training tool (`av-train`) | https://github.com/microsoft/windows-rs |
| `windows-core` | 0.62.2 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-future` | 0.3.2 | MIT OR Apache-2.0 | product / build (Windows only: `av-ransom` WMI queries, D-148; shadow-copy listing, D-153) and training tool (`av-train`) | https://github.com/microsoft/windows-rs |
| `windows-implement` | 0.60.2 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-interface` | 0.59.3 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-link` | 0.2.1 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-numerics` | 0.3.1 | MIT OR Apache-2.0 | product / build (Windows only: `av-ransom` WMI queries, D-148; shadow-copy listing, D-153) and training tool (`av-train`) | https://github.com/microsoft/windows-rs |
| `windows-result` | 0.4.1 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-strings` | 0.5.1 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-sys` | 0.52.0 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-sys` | 0.59.0 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-sys` | 0.61.2 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-targets` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows-threading` | 0.2.1 | MIT OR Apache-2.0 | product / build (Windows; `av-ransom` shadow-copy listing over WMI, D-153; also `av-train`) | https://github.com/microsoft/windows-rs |
| `windows_aarch64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows_aarch64_msvc` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows_i686_gnu` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows_i686_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows_i686_msvc` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | 0.52.6 | MIT OR Apache-2.0 | product / build | https://github.com/microsoft/windows-rs |
| `winnow` | 1.0.5 | MIT | product / build | https://github.com/winnow-rs/winnow |
| `wit-bindgen` | 0.57.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | product / build | https://github.com/bytecodealliance/wit-bindgen |
| `wnaf` | 0.14.1 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/elliptic-curves |
| `writeable` | 0.6.4 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `wyz` | 0.5.1 | MIT | product / build | https://github.com/myrrlyn/wyz |
| `x509-cert` | 0.2.5 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/formats/tree/master/x509-cert |
| `x509-parser` | 0.18.1 | MIT OR Apache-2.0 | product / build | https://github.com/rusticata/x509-parser.git |
| `xattr` | 1.7.0 | MIT OR Apache-2.0 | product / build | https://github.com/Stebalien/xattr |
| `xorf` | 0.13.0 | MIT | product / build | https://github.com/ayazhafiz/xorf — BinaryFuse16 filter construction in the hash DB v2 **builder only** (`av-scan::hashdb::build`; `default-features = false`, feature `binary-fuse`, exact pin; only dependency `libm`). Lookups use our own bounds-checked query, pinned to xorf by an equivalence test (D-72) |
| `yansi` | 1.0.1 | MIT OR Apache-2.0 | product / build | https://github.com/SergioBenitez/yansi |
| `yara-x` | 1.25.0 | BSD-3-Clause | product / build | https://github.com/VirusTotal/yara-x |
| `yara-x-macros` | 1.25.0 | BSD-3-Clause | product / build | https://github.com/VirusTotal/yara-x |
| `yara-x-parser` | 1.25.0 | BSD-3-Clause | product / build | https://github.com/VirusTotal/yara-x |
| `yara-x-proto` | 1.25.0 | BSD-3-Clause | product / build | https://github.com/VirusTotal/yara-x |
| `yaxpeax-arch` | 0.3.3 | 0BSD | product / build | https://git.iximeow.net/yaxpeax-arch/ |
| `yaxpeax-arm` | 0.4.0 | 0BSD | product / build | http://git.iximeow.net/yaxpeax-arm/ |
| `yoke` | 0.8.4 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `yoke-derive` | 0.8.4 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `zerocopy` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | product / build | https://github.com/google/zerocopy |
| `zerocopy-derive` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | product / build | https://github.com/google/zerocopy |
| `zerofrom` | 0.1.8 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | 0.1.8 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/utils |
| `zeroize_derive` | 1.5.0 | Apache-2.0 OR MIT | product / build | https://github.com/RustCrypto/utils |
| `zerotrie` | 0.2.5 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `zerovec` | 0.11.9 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | 0.11.7 | Unicode-3.0 | product / build | https://github.com/unicode-org/icu4x |
| `zip` | 9.9.0 | MIT | product / build | https://github.com/zip-rs/zip2 |
| `zlib-rs` | 0.6.9 | Zlib | product / build | https://github.com/trifectatechfoundation/zlib-rs |
| `zmij` | 1.0.23 | MIT | product / build | https://github.com/dtolnay/zmij |
| `zopfli` | 0.8.4 | Apache-2.0 | product / build | https://github.com/zopfli-rs/zopfli |

### Fuzzing workspace only (`fuzz/Cargo.lock`, never shipped)

The `av-fuzz` package depends on the project's own AGPL-3.0-or-later crates (path dependencies,
first-party, not listed). Every other crate in `fuzz/Cargo.lock` has the same version as in the main
table above, except these two:

| Crate | Version | Licence (as declared) | Used for | Source |
|---|---|---|---|---|
| `jobserver` | 0.1.35 | MIT OR Apache-2.0 | fuzzing | https://github.com/rust-lang/jobserver-rs |
| `libfuzzer-sys` | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | fuzzing | https://github.com/rust-fuzz/libfuzzer |

The RAR worker's own fuzz workspace (`crates/av-rar-worker/fuzz/Cargo.lock`, `MIT OR Apache-2.0`,
never shipped) contains only crates listed above, at the same versions (`libfuzzer-sys` and
`jobserver` from this table, everything else from the main table).

### Driver workspace only (`driver/Cargo.lock`, build-time only)

The Phase 10 driver workspace (D-200) uses `wdk-build` and `bindgen` in build scripts only; no
third-party crate is linked into `openav.sys` (it links only the WDK import libraries `ntoskrnl`,
`hal`, `wmilib`, `BufferOverflowFastFailK` and `fltMgr`, which are part of Windows/the WDK and are
not redistributed). Every other crate in `driver/Cargo.lock` has the same version as in the main
table above, except these:

| Crate | Version | Licence (as declared) | Used for | Source |
|---|---|---|---|---|
| `bindgen` | 0.73.2 | BSD-3-Clause | driver build | https://github.com/rust-lang/rust-bindgen |
| `camino` | 1.2.6 | MIT OR Apache-2.0 | driver build | https://github.com/camino-rs/camino |
| `cargo-platform` | 0.3.3 | MIT OR Apache-2.0 | driver build | https://github.com/rust-lang/cargo |
| `cargo_metadata` | 0.23.1 | MIT | driver build | https://github.com/oli-obk/cargo_metadata |
| `cexpr` | 0.6.0 | Apache-2.0/MIT | driver build | https://github.com/jethrogb/rust-cexpr |
| `clang-sys` | 1.9.1 | Apache-2.0 | driver build | https://github.com/KyleMayes/clang-sys |
| `clap-cargo` | 0.19.1 | MIT OR Apache-2.0 | driver build | https://github.com/crate-ci/clap-cargo |
| `glob` | 0.3.4 | MIT OR Apache-2.0 | driver build | https://github.com/rust-lang/glob |
| `libloading` | 0.8.9 | ISC | driver build | https://github.com/nagisa/rust_libloading/ |
| `paste` | 1.0.15 | MIT OR Apache-2.0 | driver build | https://github.com/dtolnay/paste |
| `prettyplease` | 0.3.0 | MIT OR Apache-2.0 | driver build | https://github.com/dtolnay/prettyplease |
| `wdk-build` | 0.6.0 | MIT OR Apache-2.0 | driver build | https://github.com/microsoft/windows-drivers-rs |

The bindings are generated at build time from the headers of the installed Windows Driver Kit
(Microsoft; WDK licence terms) into `OUT_DIR`; no WDK header, library or generated binding is in
this repository. `bindgen` needs `libclang` from an LLVM installation (Apache-2.0 WITH
LLVM-exception; build tool, not distributed).

### Desktop app workspace only (`ui/Cargo.lock`, Phase 12 WP E, D-305)

The desktop app `av-desktop` is its own Cargo workspace (`ui/`) and the only program that links
Tauri 2 (`tauri` 2.13.0, `wry`, `tray-icon`; no Tauri plugins). The crates below are the ones its
Windows build adds to those of the main workspace (generated from `cargo metadata
--filter-platform x86_64-pc-windows-msvc`; every other crate in `ui/Cargo.lock` has the same
version as in the main workspace or is a Linux-only Tauri dependency that is never compiled).
Licences are checked by `cargo deny --manifest-path ui/Cargo.toml --config ui/deny.toml check`
(CI `deny` job). At run time the app uses Microsoft's **WebView2 runtime**, a component of
Windows 10/11 that is not redistributed with OpenAV. No font, image or other asset is bundled
(D-306).

| Crate | Version | Licence | Used by | Source |
|---|---|---|---|---|
| `alloc-no-stdlib` | 3.0.0 | BSD-3-Clause | desktop app | https://github.com/dropbox/rust-alloc-no-stdlib |
| `alloc-stdlib` | 0.3.0 | BSD-3-Clause | desktop app | https://github.com/dropbox/rust-alloc-no-stdlib |
| `bit-set` | 0.11.1 | Apache-2.0 OR MIT | desktop app | https://github.com/contain-rs/bit-vec |
| `bit-vec` | 0.10.2 | Apache-2.0 OR MIT | desktop app | https://github.com/contain-rs/bit-vec |
| `brotli` | 9.1.3 | BSD-3-Clause AND MIT | desktop app | https://github.com/dropbox/rust-brotli |
| `brotli-decompressor` | 6.4.1 | BSD-3-Clause/MIT | desktop app | https://github.com/dropbox/rust-brotli-decompressor |
| `bs58` | 0.5.1 | MIT/Apache-2.0 | desktop app | https://github.com/Nullus157/bs58-rs |
| `byteorder` | 1.5.1 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/byteorder |
| `camino` | 1.2.6 | MIT OR Apache-2.0 | desktop app | https://github.com/camino-rs/camino |
| `cargo-platform` | 0.3.3 | MIT OR Apache-2.0 | desktop app | https://github.com/rust-lang/cargo |
| `cargo_metadata` | 0.23.1 | MIT | desktop app | https://github.com/oli-obk/cargo_metadata |
| `cargo_toml` | 1.0.1 | Apache-2.0 OR MIT | desktop app | https://gitlab.com/lib.rs/cargo_toml |
| `cfb` | 0.14.0 | MIT | desktop app | https://github.com/mdsteele/rust-cfb |
| `cookie` | 0.18.3 | MIT OR Apache-2.0 | desktop app | https://github.com/SergioBenitez/cookie-rs |
| `cssparser` | 0.38.0 | MPL-2.0 | desktop app | https://github.com/servo/rust-cssparser |
| `cssparser-macros` | 0.7.1 | MPL-2.0 | desktop app | https://github.com/servo/rust-cssparser |
| `ctor` | 1.0.14 | Apache-2.0 OR MIT | desktop app | https://github.com/mmastrac/linktime |
| `derive_more` | 2.1.1 | MIT | desktop app | https://github.com/JelteF/derive_more |
| `derive_more-impl` | 2.1.1 | MIT | desktop app | https://github.com/JelteF/derive_more |
| `dirs` | 7.0.0 | MIT OR Apache-2.0 | desktop app | https://codeberg.org/dirs/dirs-rs |
| `dirs-sys` | 0.5.0 | MIT OR Apache-2.0 | desktop app | https://github.com/dirs-dev/dirs-sys-rs |
| `dom_query` | 0.30.0 | MIT | desktop app | https://github.com/niklak/dom_query |
| `dpi` | 0.1.2 | Apache-2.0 AND MIT | desktop app | https://github.com/rust-windowing/winit |
| `dtoa` | 1.0.11 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/dtoa |
| `dtoa-short` | 0.3.5 | MPL-2.0 | desktop app | https://github.com/upsuper/dtoa-short |
| `dyn-clone` | 1.0.20 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/dyn-clone |
| `embed-resource` | 3.0.12 | MIT | desktop app | https://github.com/nabijaczleweli/rust-embed-resource |
| `erased-serde` | 0.4.11 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/erased-serde |
| `fdeflate` | 0.3.7 | MIT OR Apache-2.0 | desktop app | https://github.com/image-rs/fdeflate |
| `glob` | 0.3.4 | MIT OR Apache-2.0 | desktop app | https://github.com/rust-lang/glob |
| `hashbrown` | 0.12.3 | MIT OR Apache-2.0 | desktop app | https://github.com/rust-lang/hashbrown |
| `html5ever` | 0.40.1 | MIT OR Apache-2.0 | desktop app | https://github.com/servo/html5ever |
| `http` | 1.6.0 | MIT OR Apache-2.0 | desktop app | https://github.com/hyperium/http |
| `ico` | 0.6.0 | MIT | desktop app | https://github.com/mdsteele/rust-ico |
| `indexmap` | 1.9.3 | Apache-2.0 OR MIT | desktop app | https://github.com/bluss/indexmap |
| `infer` | 0.22.0 | MIT | desktop app | https://github.com/bojand/infer |
| `jiff` | 0.2.46 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `jiff` | 1.0.3 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `jiff-core` | 0.1.8 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `jiff-core` | 1.0.2 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `jiff-tzdb` | 0.1.10 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `jiff-tzdb` | 1.0.0 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `jiff-tzdb-platform` | 0.1.3 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `jiff-tzdb-platform` | 1.0.0 | Unlicense OR MIT | desktop app | https://github.com/BurntSushi/jiff |
| `json-patch` | 5.0.0 | MIT/Apache-2.0 | desktop app | https://github.com/idubrov/json-patch |
| `jsonptr` | 0.8.2 | MIT OR Apache-2.0 | desktop app | https://github.com/chanced/jsonptr |
| `keyboard-types` | 0.8.3 | MIT OR Apache-2.0 | desktop app | https://github.com/rust-windowing/keyboard-types |
| `markup5ever` | 0.40.0 | MIT OR Apache-2.0 | desktop app | https://github.com/servo/html5ever |
| `mime` | 0.3.18 | MIT OR Apache-2.0 | desktop app | https://github.com/hyperium/mime |
| `miniz_oxide` | 0.8.9 | MIT OR Zlib OR Apache-2.0 | desktop app | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `mio` | 1.2.5 | MIT | desktop app | https://github.com/tokio-rs/mio |
| `muda` | 0.22.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/muda |
| `new_debug_unreachable` | 1.0.6 | MIT | desktop app | https://github.com/mbrubeck/rust-debug-unreachable |
| `option-ext` | 0.2.0 | MPL-2.0 | desktop app | https://github.com/soc/option-ext.git |
| `phf` | 0.14.0 | MIT | desktop app | https://github.com/rust-phf/rust-phf |
| `phf_codegen` | 0.14.0 | MIT | desktop app | https://github.com/rust-phf/rust-phf |
| `phf_generator` | 0.14.0 | MIT | desktop app | https://github.com/rust-phf/rust-phf |
| `phf_macros` | 0.14.0 | MIT | desktop app | https://github.com/rust-phf/rust-phf |
| `phf_shared` | 0.14.0 | MIT | desktop app | https://github.com/rust-phf/rust-phf |
| `plist` | 1.10.5 | MIT | desktop app | https://github.com/ebarnard/rust-plist/ |
| `png` | 0.18.1 | MIT OR Apache-2.0 | desktop app | https://github.com/image-rs/image-png |
| `precomputed-hash` | 0.1.1 | MIT | desktop app | https://github.com/emilio/precomputed-hash |
| `quick-xml` | 0.42.0 | MIT | desktop app | https://github.com/tafia/quick-xml |
| `raw-window-handle` | 0.6.2 | MIT OR Apache-2.0 OR Zlib | desktop app | https://github.com/rust-windowing/raw-window-handle |
| `ref-cast` | 1.0.27 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/ref-cast |
| `ref-cast-impl` | 1.0.27 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/ref-cast |
| `schemars` | 0.8.22 | MIT | desktop app | https://github.com/GREsau/schemars |
| `schemars` | 0.9.0 | MIT | desktop app | https://github.com/GREsau/schemars |
| `schemars` | 1.2.3 | MIT | desktop app | https://github.com/GREsau/schemars |
| `schemars_derive` | 0.8.22 | MIT | desktop app | https://github.com/GREsau/schemars |
| `selectors` | 0.41.0 | MPL-2.0 | desktop app | https://github.com/servo/stylo |
| `serde-untagged` | 0.1.9 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/serde-untagged |
| `serde_derive_internals` | 0.29.1 | MIT OR Apache-2.0 | desktop app | https://github.com/serde-rs/serde |
| `serde_repr` | 0.1.21 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/serde-repr |
| `serde_with` | 3.25.0 | MIT OR Apache-2.0 | desktop app | https://github.com/jonasbb/serde_with/ |
| `serde_with_macros` | 3.25.0 | MIT OR Apache-2.0 | desktop app | https://github.com/jonasbb/serde_with/ |
| `serialize-to-javascript` | 0.1.2 | MIT OR Apache-2.0 | desktop app | https://github.com/chippers/serialize-to-javascript |
| `serialize-to-javascript-impl` | 0.1.2 | MIT OR Apache-2.0 | desktop app | https://github.com/chippers/serialize-to-javascript |
| `servo_arc` | 0.5.0 | MIT OR Apache-2.0 | desktop app | https://github.com/servo/stylo |
| `siphasher` | 1.0.4 | MIT OR Apache-2.0 | desktop app | https://github.com/jedisct1/rust-siphash |
| `socket2` | 0.6.5 | MIT OR Apache-2.0 | desktop app | https://github.com/rust-lang/socket2 |
| `softbuffer` | 0.4.8 | MIT OR Apache-2.0 | desktop app | https://github.com/rust-windowing/softbuffer |
| `static_vcruntime` | 3.0.0 | MIT OR Apache-2.0 OR Zlib | desktop app | https://github.com/ChrisDenton/static_vcruntime |
| `string_cache` | 0.11.0 | MIT OR Apache-2.0 | desktop app | https://github.com/servo/string-cache |
| `string_cache_codegen` | 0.11.2 | MIT OR Apache-2.0 | desktop app | https://github.com/servo/string-cache |
| `tao` | 0.38.0 | Apache-2.0 | desktop app | https://github.com/tauri-apps/tao |
| `tauri` | 2.13.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri |
| `tauri-build` | 2.8.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri |
| `tauri-codegen` | 2.8.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri |
| `tauri-macros` | 2.8.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri |
| `tauri-runtime` | 2.13.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri |
| `tauri-runtime-wry` | 2.13.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri |
| `tauri-utils` | 2.11.0 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri |
| `tauri-winres` | 0.3.7 | MIT | desktop app | https://github.com/tauri-apps/winres |
| `tendril` | 0.5.1 | MIT OR Apache-2.0 | desktop app | https://github.com/servo/html5ever |
| `tinyvec` | 1.13.3 | Zlib OR Apache-2.0 OR MIT | desktop app | https://github.com/Lokathor/tinyvec |
| `tokio` | 1.54.1 | MIT | desktop app | https://github.com/tokio-rs/tokio |
| `tray-icon` | 0.27.0 | MIT OR Apache-2.0 | desktop app | https://github.com/tauri-apps/tray-icon |
| `typeid` | 1.0.3 | MIT OR Apache-2.0 | desktop app | https://github.com/dtolnay/typeid |
| `unicode-segmentation` | 1.13.3 | MIT OR Apache-2.0 | desktop app | https://github.com/unicode-rs/unicode-segmentation |
| `urlpattern` | 0.6.0 | MIT | desktop app | https://github.com/denoland/rust-urlpattern |
| `vswhom` | 0.1.0 | MIT | desktop app | https://github.com/nabijaczleweli/vswhom.rs |
| `vswhom-sys` | 0.1.3 | MIT | desktop app | https://github.com/nabijaczleweli/vswhom-sys.rs |
| `web-time` | 1.1.0 | MIT OR Apache-2.0 | desktop app | https://github.com/daxpedda/web-time |
| `web_atoms` | 0.3.0 | MIT OR Apache-2.0 | desktop app | https://github.com/servo/html5ever |
| `webview2-com` | 0.39.1 | MIT | desktop app | https://github.com/wravery/webview2-rs |
| `webview2-com-macros` | 0.8.1 | MIT | desktop app | https://github.com/wravery/webview2-rs |
| `webview2-com-sys` | 0.39.1 | MIT | desktop app | https://github.com/wravery/webview2-rs |
| `window-vibrancy` | 0.8.1 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/tauri-plugin-vibrancy |
| `windows-link` | 0.101.0 | MIT OR Apache-2.0 | desktop app | https://github.com/microsoft/windows-rs |
| `windows-sys` | 0.101.0 | MIT OR Apache-2.0 | desktop app | https://github.com/microsoft/windows-rs |
| `windows-version` | 0.1.7 | MIT OR Apache-2.0 | desktop app | https://github.com/microsoft/windows-rs |
| `winreg` | 0.56.0 | MIT | desktop app | https://github.com/gentoo90/winreg-rs |
| `wry` | 0.58.2 | Apache-2.0 OR MIT | desktop app | https://github.com/tauri-apps/wry |

## 3. Claude Code skills, agents and commands

Imported into `.claude/` (development tooling, not part of the product). Sources, pinned commits,
licences, copyright notices and the vetting notes are in
[`.claude/THIRD_PARTY.md`](.claude/THIRD_PARTY.md); licence texts are in [`LICENSES/`](LICENSES/)
(`MIT.txt`, `Apache-2.0.txt`).

| Source | Licence | What |
|---|---|---|
| `obra/superpowers` | MIT | workflow skills (brainstorming, plans, TDD, debugging, code review, worktrees, verification) |
| `actionbook/rust-skills` | MIT | Rust skills (router, error handling, concurrency, performance, unsafe checker) |
| `anthropics/claude-plugins-official` (`pr-review-toolkit`) | Apache-2.0 | review agents and the `review-pr` command |

The project's own skills (`.claude/skills/audit`, `.claude/skills/docs`, `.claude/skills/c-cpp-safety`)
are first-party.

## 4. CI services and GitHub Actions

Used only by `.github/workflows/ci.yml`; not distributed with the software.

| Action | Licence |
|---|---|
| `actions/checkout@v4`, `actions/upload-artifact@v4` | MIT |
| `Swatinem/rust-cache@v2` | LGPL-3.0 (runs in CI only; not linked or distributed) |
| `EmbarkStudios/cargo-deny-action@v2` | MIT OR Apache-2.0 |
| `taiki-e/install-action@v2` | Apache-2.0 OR MIT |

Tools run in CI or audits (not distributed): rustup/Cargo toolchain, cargo-deny, cargo-audit
(RustSec advisory database, CC0-1.0), cargo-fuzz/libFuzzer, cargo-cyclonedx (SBOM job;
Apache-2.0), `reuse` (REUSE lint in the `audit` skill; GPL-3.0-or-later, run only, never linked),
clang-tidy, cppcheck, and UPX 4.2.4 (`upx-4.2.4-win64.zip` from the official GitHub release,
SHA-256 verified; GPL-2.0-or-later with the UPX stub exception; run only by the Windows CI step
"Emulation acceptance (UPX-packed test program)" to pack an own test program at test time,
never linked, shipped or committed; D-111 (g)). The CI `driver` job (D-207) uses the WDK tools of
the `windows-2022` runner image (`infverif`, `inf2cat`, `signtool`) and LLVM's `libclang` for bindgen.

Inno Setup 6 (the copy on the `windows-2022` runner image; Inno Setup License, a permissive
licence allowing redistribution of compiled installers) compiles `OpenAV-Setup.exe` in
`.github/workflows/package.yml` (D-480). Its setup and uninstaller stubs are part of that
installer executable, a test artifact of the workflow; nothing of Inno Setup is committed.

## 5. Data, standards and specifications

<!-- REUSE-IgnoreStart -->

| Item | Use | Terms |
|---|---|---|
| **EICAR anti-malware test file** | The 68-byte test string, assembled at run time by `av_testkit::eicar()` and matched by `rules/yara/` (hex-encoded); never stored in one piece | Published by EICAR for testing anti-malware products |
| **MITRE ATT&CK®** | Technique IDs and names in `docs/COVERAGE.md`, rule `attack` metadata | © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation (ATT&CK Terms of Use). |
| Microsoft Authenticode / PE-COFF, Win32 API documentation | Specifications implemented in `av-sig`, `av-scan::pe`, `av-fs`, `av-device` | Specifications only; bindings come from the `windows-sys` crate |
| International standards (NIST SP 800-38D / 800-56C, ISO/IEC 29147 / 30111, CVSS, CWE, …) | Cited in `docs/STANDARDS.md`, `docs/CRYPTO_POLICY.md`, `SECURITY.md` | Referenced, not reproduced |
| **Public Suffix List** | Compiled into the `psl` crate (via `yara-x`), see §2 | MPL-2.0 — binary distributions point to its source |
| **EMBER2024** feature dataset (Hugging Face `joyce8/EMBER2024`) | Test data of the Phase 7 parity test: `challenge.zip` is downloaded into the git-ignored `/data`; only SHA-256 hashes of 395 of its lines and of thrember's vectors for them are committed (`crates/av-ml/tests/golden/ember_challenge.json`, D-122). Training, validation and test data of Phase 7 WP B (never committed; streamed from the archives, D-126); the models in `models/` are our own artefacts trained on it (`docs/ML_REPORT.md`) | Apache-2.0; cite Joyce et al., "EMBER2024 — A Benchmark Dataset for Holistic Evaluation of Malware Classifiers" (KDD 2025) |
| **No More Ransom** (nomoreransom.org) | Links only in `rules/ransom/families.toml` (Crypto Sheriff, decryption-tools page; per-family notes of what the portal listed on 2026-11-30); nothing downloaded, bundled or uploaded (D-152) | Website disclaimer read 2026-11-30: linking is not restricted, tools are supplied and supported by their owners, use is at the user's own risk, decryption is not guaranteed; the participants' names and logos are not used |
| **GNU AGPLv3 logo**, Turkish adaptation ("Özgür Yazılım") | `docs/assets/agplv3-with-text-tr.png`, shown in the README's licence section; not compiled into or shipped with any program (D-294) | Public domain: the GNU Project's official licence logos (José Obed, https://www.gnu.org/graphics/license-logos.html) are public domain and the adaptation is offered the same way (`LICENSES/LicenseRef-PublicDomain.txt`, `REUSE.toml`) |
| Publicly documented ransomware indicators (encrypted-file name patterns, note file names, fixed file markers) | Our own summary in `rules/ransom/families.toml`; no note text | Facts, written in our own words |
| NTFS on-disk format (Linux-NTFS project documentation, Microsoft `FILE_RECORD_SEGMENT_HEADER` / attribute documentation) | Layouts implemented by `av-ransom::recovery::ntfs` (D-150); no code taken | Specifications only |
| JA3 TLS client fingerprint (salesforce/ja3 README, BSD-3-Clause) and JA4 client fingerprint (FoxIO-LLC/ja4 `technical_details/JA4.md`, BSD-3-Clause) | Fingerprint definitions implemented by `av-net::fingerprint` (D-402); test vectors from the specifications' own examples; the JA4+ family (FoxIO licence) is not used | Specifications only; no code taken |
| TLS 1.3 / 1.2 ClientHello (RFC 8446, RFC 5246), GREASE (RFC 8701), DNS (RFC 1035, RFC 3596), pcap / pcapng file formats (IETF drafts), `Microsoft-Windows-NDIS-PacketCapture` event layout | Formats implemented by `av-net::{tls, dns, pcap, packet, capture}` (D-402, D-404, D-405) | Specifications only; no code taken |

<!-- REUSE-IgnoreEnd -->

### Development-only tools (never shipped, never in the build or tests)

The golden files of `av-ml::features` (Phase 7 WP A, D-122) were produced once with these, in a
scratch Python virtual environment outside the repository (`tools/ember-golden/`, exact versions
in its `requirements.txt`):

| Tool | Version | Licence | Use |
|---|---|---|---|
| thrember (EMBER2024 feature version 3) | commit `0ef753e81d98bf209f71b03cd331dfc190b5b54d` | Apache-2.0 | Reference extractor and vectorizer (its `features.py`, loaded directly) |
| pefile | 2024.8.26 | MIT | PE parsing inside thrember |
| signify | 0.7.1 | MIT | Authenticode parsing inside thrember |
| asn1crypto / oscrypto / certvalidator / mscerts | 1.5.1 / git `76bfdcb` / 0.11.1 / 2026.11.17 | MIT / MIT / MIT / MPL-2.0 | signify dependencies |
| NumPy / SciPy / scikit-learn / joblib / threadpoolctl | 2.5.5 / 1.18.1 / 1.9.1 / 1.6.0 / 3.8.0 | BSD-3-Clause | Arithmetic and `FeatureHasher` inside thrember |
| ARM optimized-routines | commit `b5a21653…` | MIT OR Apache-2.0 WITH LLVM-exception | Source of the `arm_log.rs` port (section 1a) |

Planned, not yet used (see `docs/RESEARCH.md`, `docs/PLAN_ADDENDUM_HYDRADRAGON.md`; none of it is
committed):

| Item | Terms as recorded | Consequence |
|---|---|---|
| abuse.ch SSL Blacklist (and Feodo Tracker, YARAify) | CC0 per abuse.ch terms of use §3.4 | May be bundled |
| abuse.ch URLhaus, MalwareBazaar, ThreatFox | abuse.ch terms of use §4: commercial use may need a paid subscription (Spamhaus) | Fetch locally; never redistribute |
| Tranco top-sites list | No explicit licence; inputs include CC BY-NC / BY-SA lists | Do not redistribute (P-HD-10) |
| JA4+ fingerprints (beyond JA4 client) | FoxIO licence (restricts monetisation) | Not used; JA3 / JA4 client only (P-HD-10) |
| Microsoft vulnerable driver blocklist | Microsoft-provided OS policy | Read on the system only; not redistributed |
| Public stolen/abused code-signing certificate lists (Phase 1.5 signer lists) | Not yet verified | Verify the terms of each list before bundling any entry |
| `libmwemu` (Phase 6.5 emulation) | Apache-2.0, crates.io 1.0.2 | A dependency of the AGPL `av-emu-worker` since D-106 (admitted by D-105: `webpki-roots` CDLA-Permissive-2.0 allowed, the `tempdir`/`remove_dir_all` advisories ignored with a reason; section 2); its Windows-DLL download path is never used (D-98, D-99, D-107) |
| Windows system DLLs needed by libmwemu | Microsoft software | Never bundled or downloaded by OpenAV; on Windows the worker reads the host's own `System32`/`SysWOW64` in place, elsewhere PE images are not emulated (D-99, D-107) |
| Mandiant capa-rules (https://github.com/mandiant/capa-rules) | Apache-2.0 (upstream `LICENSE.txt` is the standard text, `LICENSES/Apache-2.0.txt`; no NOTICE file, no per-file headers; copyright 2020 Google LLC and the rule authors named in each rule's `meta.authors`) | Vendored **unmodified** at commit `ffd03fc584e87fed57ddf225c8ab3cd0345dc8cf` (2026-11-06) under `rules/capa/`: the 16 main folders (663 rules, plus upstream's `internal/limitation/static/README.md`), without `nursery/`, `malware-family/` and the repository files; compiled into `av-scan` and matched by the own Rust matcher `av-scan::capa` (the capa engine, Python, is not used). Every match shows the rule's authors, references, ATT&CK and MBC; `REUSE.toml` annotates the folder. Update procedure: `docs/RULES.md` section 9 (D-114, D-115) |
| Neo23x0 signature-base (https://github.com/Neo23x0/signature-base) | Detection Rule License 1.1 (`LICENSES/LicenseRef-DRL-1.1.txt`); a few rules MIT, CC BY 4.0 or Open Government Licence v3 per their own meta (texts in `LICENSES/`); rules under other licences (CC BY-NC 4.0, Volexity, CAPEv2) are left out | Imported by `tools/rules-import/import_rules.py` (D-284) into `rules/yara/thirdparty_signature_base_1.yar`…`_3.yar` (YARA rules, parts below the 4 MiB rule-file limit), `rules/yara/thirdparty_signature_base_hashes.yar` (hash IOCs) and `rules/net/thirdparty_signature_base.txt` (C2 IOCs); original meta kept and author, source and licence named in every rule's description; commit recorded in each file's header |
| ReversingLabs YARA rules (https://github.com/reversinglabs/reversinglabs-yara-rules) | MIT, © 2020 ReversingLabs (`LICENSES/MIT.txt`) | Imported by `tools/rules-import/import_rules.py` (D-284) into `rules/yara/thirdparty_reversinglabs.yar`; original meta kept, author and source named in every description; commit recorded in the file header |
| abuse.ch Feodo Tracker IP blocklist and SSL Blacklist JA3 fingerprints | CC0 by abuse.ch's terms of use (`LICENSES/CC0-1.0.txt`); MalwareBazaar, ThreatFox and URLhaus are not used (Spamhaus-licensed since 2025) | `rules/net/thirdparty_abusech.txt`, generated by `tools/rules-import/import_rules.py` (D-284) |
| CAPE Sandbox (CAPEv2) | GPL-3.0 | Separate service operated by the user, reached only over its REST API `apiv2` by `av-detonate` (Phase 11, D-99 (e), D-184); no code linked, vendored or ported; the endpoint list and answer shapes were read from `web/apiv2/urls.py` and `views.py` (2026-11-30) |
| Claude API (Anthropic) / OpenAI-compatible chat-completions servers | Provider terms of service | Optional LLM analyst providers chosen and configured by the user (Phase 11, D-187); reached over HTTPS/HTTP only after consent; no SDK or provider code is used (requests are built by `av-llm`) |
| Speakeasy, Unicorn, Qiling, DRAKVUF | MIT on GPL-2.0 Unicorn / GPL-2.0 / GPL / IPC-reaching licence | Not used (D-99) |

## 6. Ideas and references (no code taken)

| Source | Licence | What was taken |
|---|---|---|
| HydraDragonAntivirus | GPL-2.0 / AGPL-3.0 | Ideas only, from a written review (`docs/PLAN_ADDENDUM_HYDRADRAGON.md`); its source was not copied or read-and-rewritten (D-04, clean room) |
| Windows-driver-samples, `filesys/miniFilter/scanner` (Microsoft) | MIT | The user-mode pattern of overlapped `FilterGetMessage` calls with synchronous `FilterReplyMessage` from worker threads (`av-driver-client`, D-212); no code copied |
| pe-sieve (hasherezade) | BSD-2-Clause | Approach for comparing loaded images with files on disk (planned, Phase 6) |
| pefile 2024.8.26, signify 0.7.1, scikit-learn `FeatureHasher`, NumPy reductions | MIT, MIT, BSD-3-Clause, BSD-3-Clause | Their observable behaviour, reproduced bit for bit by `av-ml::features` for EMBER2024 feature parity (D-120, D-121); the copied tables are listed in section 1a |
| Published research cited in `docs/RESEARCH.md` and `docs/THREAT_MODEL.md` (EMBER papers, monotonic classifiers, confident learning, vendor and CVE write-ups) | various | Ideas and threat scenarios; cited with links |
