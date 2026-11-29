---
name: c-cpp-safety
description: Use when touching, reviewing, building, or wrapping C/C++ code in this repo - vendored C/C++ built through the `cc` crate (for example UnRAR via `unrar_sys`, or `ring`'s C/asm via libmwemu in `av-emu-worker`), `build.rs` files, `extern "C"` declarations, bindgen output, or any Rust<->C/C++ FFI boundary. Covers compiler warnings, clang-tidy, cppcheck, ASan/UBSan runs, libFuzzer targets, and the FFI rules for ownership, null pointers, buffer lengths, error returns, and panics.
---

# C/C++ Safety

## Overview

C and C++ enter this project only through dependencies compiled by a build
script and called over FFI. That code parses attacker-controlled input
(archives handed to an antivirus scanner), so every memory-safety bug in it is
a potential code-execution bug in a privileged process.

**Core principle:** the Rust side never trusts the C/C++ side, and the C/C++
side never sees a Rust panic. Every claim of "it is safe" is backed by a tool
run whose output you read, not by inspection alone.

For `unsafe` Rust in general (SAFETY comments, raw pointers, layout) use the
`unsafe-checker` skill alongside this one.

## When to Use

- Adding, updating, or patching a crate that compiles C/C++ (`cc`, `cmake`,
  `bindgen`, any `*-sys` crate)
- Writing or reviewing `extern "C"` blocks, callbacks passed to C, or
  `#[no_mangle] extern "C" fn` exports
- Writing or changing a `build.rs`
- A crash, hang, or sanitizer report whose stack includes C/C++ frames
- Adding first-party C/C++ sources to the repo

## Workflow

1. **Locate the boundary.** List every `extern` block, every `unsafe` call
   into the C/C++ API, and every callback C can invoke.
2. **Check each call against the FFI rules below.** One finding per violated
   rule, with `file:line`.
3. **Build with warnings on** and read them.
4. **Run static analysis** (clang-tidy, cppcheck) on C/C++ you own or patch.
5. **Run the tests under ASan + UBSan.**
6. **Fuzz every parser entry point** that takes untrusted bytes.
7. **Report** what ran, what it printed, and what could not be run on this
   platform. A tool you could not run is a stated gap, never a pass.

## Rust <-> C/C++ FFI Rules

| Topic | Rule |
|-------|------|
| Ownership | State for every pointer who allocates and who frees. Memory is freed by the allocator that created it: never `free()` a `Box`/`CString`, never drop a C allocation with Rust's allocator. Wrap C handles in a type whose `Drop` calls the C destructor exactly once. |
| Borrow vs. transfer | `CString::as_ptr()` lends; the `CString` must outlive the call (bind it to a variable first). `into_raw()` transfers and must be paired with `from_raw()`. |
| Null pointers | Check every pointer returned by C before use (`ptr.is_null()` or `NonNull::new`). Check every pointer C hands to a Rust callback. Never build a reference or slice from an unchecked pointer. |
| Buffer lengths | Pass pointer and length together; never rely on NUL termination for binary data. Validate lengths reported by C against the real capacity before `slice::from_raw_parts`. Use checked arithmetic for sizes; `len * size_of::<T>()` must not overflow. Zero-length slices still need a non-null, aligned pointer. |
| Strings | C strings are bytes, not UTF-8: use `CStr::to_bytes` or `to_string_lossy`. Reject interior NULs with `CString::new` and handle the error. Use the wide-string API variants on Windows; convert with `OsStr` helpers, never by casting. |
| Types | Use `core::ffi` / `libc` types (`c_int`, `c_char`, `c_long`, `size_t`). `long` is 32 bits on Windows and 64 on Linux; do not write `i64`. Mirror structs with `#[repr(C)]` and check packing pragmas in the header. Prefer bindgen output over hand-written declarations and regenerate it when the header changes. |
| Error returns | Check every return code; map it to a `Result` at the boundary. Read `errno`/`GetLastError` immediately, before any other call. After an error, treat out-parameters as uninitialised. Rust functions exported to C report failure through the return value, never by panicking. |
| Panics | A panic must not unwind into C/C++ frames. Wrap the whole body of every `extern "C" fn` and every callback passed to C in `std::panic::catch_unwind`, convert the failure to an error code, and store the payload for the Rust caller if needed. Do not rely on `panic = "abort"` being set in every profile. |
| C++ exceptions | A C++ exception must not cross into Rust. Any C++ entry point called from Rust needs a `catch (...)` at its `extern "C"` shim that turns the exception into an error code. |
| Callbacks and user data | The `void*` user-data pointer must stay valid for as long as C can call back; unregister before dropping. Document which thread the callback runs on. |
| Threads | Assume a C library is not thread-safe unless its documentation says so. Do not implement `Send`/`Sync` for a handle wrapper without that evidence; guard global state with a mutex. |
| Uninitialised memory | Use `MaybeUninit` for out-parameters and call `assume_init` only after the C call reported success. |
| Untrusted sizes | Every size, count, or offset that originates from the scanned file is hostile. Bound it (maximum entry size, maximum entry count, maximum nesting depth, total output budget) before it reaches an allocation or a copy. |

Every `unsafe` block at the boundary carries a `// SAFETY:` comment naming
the rule it relies on and why the precondition holds here.

## Building Vendored C/C++ with the `cc` Crate

For a `build.rs` this repo owns:

```rust
let mut b = cc::Build::new();
b.cpp(true)
    .files(sources)
    .warnings(true)          // -Wall / /W4 (on by default; keep it explicit)
    .extra_warnings(true)    // -Wextra
    .flag_if_supported("-Wformat=2")
    .flag_if_supported("-Wconversion")
    .flag_if_supported("-Wshadow")
    .flag_if_supported("-fstack-protector-strong")
    .flag_if_supported("/sdl")       // MSVC: extra security checks
    .flag_if_supported("/guard:cf")  // MSVC: control-flow guard
    .define("_FORTIFY_SOURCE", "2"); // effective only with optimisation, glibc
b.compile("vendored");
```

- Emit `cargo:rerun-if-changed=` for every source and header, and
  `cargo:rerun-if-env-changed=` for every variable the script reads.
- Never fetch sources at build time. Vendored code is pinned in the repo or in
  a crate with a checksum in `Cargo.lock`; record the upstream version.
- Do not add `-w` or `.warnings(false)` to quieten a vendored build. Fix the
  warning, or suppress the single diagnostic with a comment that says why.
- `warnings_into_errors(true)` belongs in CI for first-party C/C++ only; a
  compiler upgrade must not break a release build of third-party code.
- For a third-party `*-sys` crate (such as `unrar_sys`) the build script is
  not ours. `cc` honours `CFLAGS`, `CXXFLAGS`, and the target-specific
  `CXXFLAGS_<target>` variables, so warning and sanitizer flags are injected
  from the environment for a diagnostic build without patching the crate.
  Cargo hides build-script output on success; read it with `cargo build -vv`.
- Keep the C runtime consistent: this project links the CRT statically on
  `x86_64-pc-windows-msvc`. The `cc` crate follows `crt-static`; do not
  override `/MT` or `/MD` by hand.

## Static Analysis

Run on first-party C/C++ and on any patch applied to vendored code. Findings
in untouched third-party code are reported upstream and triaged, not silently
fixed in place.

```bash
# clang-tidy (needs a compile_commands.json or explicit flags after --)
clang-tidy path/to/file.cpp \
  -checks='clang-analyzer-*,bugprone-*,cert-*,cppcoreguidelines-pro-bounds-*,misc-*,performance-*' \
  -- -std=c++17 -Ipath/to/include

# cppcheck
cppcheck --enable=warning,portability,performance --inconclusive \
  --std=c++17 --error-exitcode=1 --inline-suppr -Ipath/to/include path/to/src
```

Suppress a false positive on its own line (`// NOLINT(check-name)`,
`// cppcheck-suppress id`) with a reason. No blanket suppressions.

## Sanitizer Runs (ASan / UBSan)

The C/C++ objects and the final link must both be instrumented.

```bash
# Linux/macOS, clang toolchain, nightly Rust for -Zsanitizer
export CC=clang CXX=clang++
export CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g"
export CXXFLAGS="$CFLAGS"
export RUSTFLAGS="-Zsanitizer=address"
export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
cargo +nightly test -Zbuild-std --target x86_64-unknown-linux-gnu -p <crate>
```

- `--target` is required so build scripts and proc macros are not
  instrumented.
- Setting `RUSTFLAGS` replaces the `rustflags` from `.cargo/config.toml`.
  Do it only in a dedicated sanitizer job, never in the release build.
- On MSVC use `/fsanitize=address` in `CFLAGS`/`CXXFLAGS`; UBSan is not
  available there, so run the UBSan pass on Linux or with clang-cl.
- `cargo miri` cannot execute foreign code. It checks the Rust side only and
  does not replace a sanitizer run for FFI.
- A sanitizer report is a bug until proven otherwise. Reproduce, reduce the
  input, keep it as a regression test.

## Fuzzing with libFuzzer

Every function that feeds untrusted bytes into C/C++ gets a fuzz target.
From Rust, `cargo fuzz` drives libFuzzer and enables ASan by default:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Call the safe Rust wrapper, exactly as production code does.
    let _ = my_crate::scan_archive_bytes(data); // placeholder: use the real entry point
});
```

```bash
CC=clang CXX=clang++ CFLAGS="-fsanitize=address,fuzzer-no-link -g" CXXFLAGS="$CFLAGS" \
  cargo +nightly fuzz run <target> -- -max_len=1048576 -timeout=10 -rss_limit_mb=2048
```

For a standalone C/C++ target:

```cpp
#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_archive(data, size);   // no global state, no exit(), no leaks
    return 0;
}
// clang++ -g -O1 -fsanitize=fuzzer,address,undefined target.cpp lib.a -o fuzz_target
```

- Instrument the C/C++ objects (`fuzzer-no-link`) or coverage will stop at the
  FFI boundary and the fuzzer will learn nothing about the parser.
- Seed the corpus with small valid samples of each format and add a
  dictionary of magic bytes.
- The target must be deterministic, must not write outside a temp directory,
  and must return normally on malformed input.
- Hangs and out-of-memory are findings: an archive that makes the scanner
  spin or allocate without bound is a denial of service.
- Commit minimised crash inputs as regression tests. Never commit live
  malware samples as corpus entries.

## Review Checklist

- [ ] Every pointer from C is null-checked before use
- [ ] Every length from C or from the input file is bounded and overflow-checked
- [ ] Every C return code is checked and mapped to `Result`
- [ ] Every allocation is freed exactly once, by the allocator that made it
- [ ] Every `extern "C" fn` and callback body is wrapped in `catch_unwind`
- [ ] No C++ exception can reach a Rust frame
- [ ] Every `unsafe` block has a `// SAFETY:` comment
- [ ] `Send`/`Sync` on handle wrappers is justified by the library's documentation
- [ ] Build shows no new warnings (`cargo build -vv` output read)
- [ ] ASan/UBSan test run is clean, or the gap is stated
- [ ] A fuzz target exists for each untrusted-input entry point and ran clean for a stated duration

## Common Rationalizations

| Excuse | Reality |
|--------|---------|
| "It's a widely used library, it's fine" | Archive parsers are among the most exploited code in security products. Popularity is not a sanitizer run. |
| "The crate's safe wrapper handles it" | The wrapper is the code under review. Read it against the rules table. |
| "`panic = \"abort\"` is set, so `catch_unwind` is unnecessary" | Profiles, test builds, and downstream users differ. The boundary must be correct on its own. |
| "The length comes from the header, it's accurate" | The header is attacker-controlled input. Bound it. |
| "Sanitizers don't work on Windows, skip it" | ASan works on MSVC; run UBSan on Linux. State what ran where. |
| "Vendored warnings are noise" | Read them once. Truncation and sign-conversion warnings in a parser are leads. |
