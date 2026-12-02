#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
# Runs every available static/dynamic analysis tool for each language in the repo and writes
# logs plus a machine-readable summary to $OUT (default: target/audit). Local only: it never
# sends data anywhere and never executes sample files. Tools that are missing are reported as
# SKIPPED, not silently ignored.
#
# Usage: .claude/skills/audit/scripts/run-tools.sh [--quick] [--no-sanitizers] [--fuzz-seconds N]
set -uo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT" || exit 2
OUT="${OUT:-$ROOT/target/audit}"
QUICK=0; SANITIZERS=1; FUZZ_SECONDS=20
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1; SANITIZERS=0; FUZZ_SECONDS=0 ;;
    --no-sanitizers) SANITIZERS=0 ;;
    --fuzz-seconds) shift; FUZZ_SECONDS="${1:-20}"
      case "$FUZZ_SECONDS" in ''|*[!0-9]*) echo "--fuzz-seconds needs a non-negative integer" >&2; exit 2;; esac ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
mkdir -p "$OUT"
SUMMARY="$OUT/summary.tsv"
printf 'check\tstatus\tlog\n' > "$SUMMARY"

have() { command -v "$1" >/dev/null 2>&1; }
cargo_has() { cargo "$1" --version >/dev/null 2>&1; }
nightly() { rustup run nightly rustc --version >/dev/null 2>&1; }

# run <name> <command...> — records PASS/FAIL with the log path.
run() {
  local name="$1"; shift
  local log="$OUT/$name.log"
  echo "== $name: $*" >&2
  if "$@" >"$log" 2>&1; then status=PASS; else status=FAIL; fi
  printf '%s\t%s\t%s\n' "$name" "$status" "$log" >> "$SUMMARY"
}
skip() { printf '%s\tSKIPPED (%s)\t-\n' "$1" "$2" >> "$SUMMARY"; echo "== $1: SKIPPED ($2)" >&2; }

# ---------------------------------------------------------------- language detection
FIRST_PARTY_C=$(git ls-files '*.c' '*.h' '*.cc' '*.cpp' '*.cxx' '*.hpp' '*.hh' | grep -v -E '^(target|fuzz/target)/' || true)
echo "first-party C/C++ files: $(printf '%s' "$FIRST_PARTY_C" | grep -c . || true)" > "$OUT/languages.txt"
git ls-files | sed -E 's/.*\.([^./]+)$/\1/;t;s/.*/(none)/' | sort | uniq -c | sort -rn >> "$OUT/languages.txt"

# ---------------------------------------------------------------- Rust
if [ -f Cargo.toml ]; then
  run rust-fmt cargo fmt --all --check
  run rust-clippy cargo clippy --workspace --all-targets -- -D warnings
  run rust-test cargo test --workspace
  if rustup target list --installed 2>/dev/null | grep -q x86_64-pc-windows-msvc; then
    # Only the two worker programs are excluded: unrar_sys must compile UnRAR C++ for MSVC (D-83;
    # formerly av-scan, av-cli and av-sim's tests, D-29, D-36, D-51) and ring's build script
    # (via libmwemu) needs MSVC's tools (D-105 (c)). The native Windows CI job builds both.
    run rust-check-windows cargo check --workspace --all-targets --target x86_64-pc-windows-msvc --exclude av-rar-worker --exclude av-emu-worker
  else skip rust-check-windows "rust-std for x86_64-pc-windows-msvc not installed"; fi
  if cargo_has deny; then
    run rust-deny cargo deny check
    # The fuzz/ workspace: root policy plus an NCSA exception for libfuzzer-sys only (D-70).
    [ -f fuzz/Cargo.toml ] && run rust-deny-fuzz cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check
    # The RAR worker's own (permissive) fuzz workspace, same config (D-80).
    [ -f crates/av-rar-worker/fuzz/Cargo.toml ] && run rust-deny-fuzz-rar cargo deny --manifest-path crates/av-rar-worker/fuzz/Cargo.toml --config fuzz/deny.toml check
  else skip rust-deny "cargo-deny not installed"; fi
  if cargo_has audit; then
    run rust-audit cargo audit --deny warnings
    [ -f fuzz/Cargo.lock ] && run rust-audit-fuzz cargo audit --deny warnings -f fuzz/Cargo.lock
    [ -f crates/av-rar-worker/fuzz/Cargo.lock ] && run rust-audit-fuzz-rar cargo audit --deny warnings -f crates/av-rar-worker/fuzz/Cargo.lock
  else skip rust-audit "cargo-audit not installed"; fi
  run rust-doc env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

  # The desktop app workspace (Phase 12 WP E, D-305): its view models and the web-source guard
  # on this host, the Tauri shell type-checked for Windows when that target is installed, its
  # own licence/advisory gates, and the front end's JavaScript syntax.
  if [ -f ui/Cargo.toml ]; then
    run ui-fmt cargo fmt --manifest-path ui/Cargo.toml --check -p av-desktop-model -p av-desktop
    run ui-clippy-model cargo clippy --manifest-path ui/Cargo.toml -p av-desktop-model --all-targets -- -D warnings
    run ui-test-model cargo test --manifest-path ui/Cargo.toml -p av-desktop-model
    if rustup target list --installed 2>/dev/null | grep -q x86_64-pc-windows-msvc; then
      run ui-clippy-windows cargo clippy --manifest-path ui/Cargo.toml --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
    else skip ui-clippy-windows "rust-std for x86_64-pc-windows-msvc not installed"; fi
    if cargo_has deny; then run ui-deny cargo deny --manifest-path ui/Cargo.toml --config ui/deny.toml check
    else skip ui-deny "cargo-deny not installed"; fi
    if cargo_has audit; then run ui-audit sh -c 'cd ui && cargo audit --deny warnings'
    else skip ui-audit "cargo-audit not installed"; fi
    if have node; then run ui-js-syntax node --check ui/av-desktop/web/app.js
    else skip ui-js-syntax "node not installed"; fi
  fi

  # Licence boundary of the RAR worker (D-80): UnRAR is linked into av-rar-worker only, and the
  # worker and its protocol crate depend on no AGPL crate (SPDX evaluation in the test).
  cargo tree -i unrar_sys -e normal,build,dev --target all --prefix none --format '{p}' > "$OUT/unrar-linkage.txt" 2>&1
  if grep -E '^av-' "$OUT/unrar-linkage.txt" | grep -vqE '^av-rar-worker '; then ul=FAIL; else ul=PASS; fi
  printf 'unrar-linkage	%s	%s
' "$ul" "$OUT/unrar-linkage.txt" >> "$SUMMARY"
  run rar-licence-boundary cargo test -p av-rar-worker --test licence_boundary

  # unsafe inventory and SAFETY comments (the clippy lint enforces it; this lists them for review)
  grep -rn --include='*.rs' -E '\bunsafe\b' crates fuzz 2>/dev/null | grep -vE '^[^:]+:[0-9]+:\s*//' > "$OUT/unsafe-inventory.txt" || true
  printf 'rust-unsafe-inventory\tINFO (%s lines)\t%s\n' "$(wc -l < "$OUT/unsafe-inventory.txt")" "$OUT/unsafe-inventory.txt" >> "$SUMMARY"

  # FFI surface: extern blocks/fns, no_mangle exports, raw Win32 calls, -sys crates and native builds
  {
    echo "# first-party FFI declarations/exports"
    grep -rn --include='*.rs' -E 'extern "(C|system)"|#\[(unsafe\()?no_mangle|#\[(unsafe\()?export_name' crates fuzz || true
    echo; echo "# -sys crates in the dependency graph"
    cargo tree --workspace --target all --prefix none > "$OUT/cargo-tree.txt" 2>&1 || echo "ERROR: cargo tree failed (see cargo-tree.txt) — FFI inventory incomplete"
    grep -oE '^[A-Za-z0-9_-]+[-_]sys v[0-9.]+' "$OUT/cargo-tree.txt" | sort -u || true
    echo; echo "# crates with native build steps (cc / cmake / bindgen)"
    for t in cc cmake bindgen; do
      out=$(cargo tree --workspace --target all -i "$t" -e build --prefix none 2>&1) && echo "$out" | sed "s/^/[$t] /" ||
        { echo "$out" | grep -q "did not match any packages" || echo "ERROR: cargo tree -i $t failed: $out"; }
    done
  } > "$OUT/ffi-surface.txt"
  printf 'ffi-surface\tINFO\t%s\n' "$OUT/ffi-surface.txt" >> "$SUMMARY"

  # Fuzz coverage: every crate that denies indexing_slicing (= parses untrusted input) and has public
  # functions must be a dependency of the fuzz crate; every "covered by the `X` fuzz target" doc
  # reference must name an existing target.
  {
    # Targets of fuzz/ and of crate-owned fuzz workspaces (crates/<crate>/fuzz, e.g. the RAR
    # worker's, which must not be linked into the AGPL fuzz/ workspace; D-80).
    targets=$(for m in fuzz/Cargo.toml crates/*/fuzz/Cargo.toml; do
      [ -f "$m" ] && grep -E '^name = ' "$m" | sed -E 's/name = "(.*)"/\1/' | tail -n +2
    done)
    echo "# fuzz targets"; echo "$targets"
    echo; echo "# parser crates vs fuzz crate dependencies"
    for lib in crates/*/src/lib.rs; do
      crate=$(basename "$(dirname "$(dirname "$lib")")")
      grep -q 'deny(clippy::indexing_slicing)' "$lib" || continue
      if grep -rqE '^\s*pub (fn|mod)' "$(dirname "$lib")"; then
        if grep -q "^$crate = " fuzz/Cargo.toml 2>/dev/null || [ -f "crates/$crate/fuzz/Cargo.toml" ]; then echo "OK      $crate"; else echo "MISSING $crate (parses untrusted input, has public API, no fuzz target)"; fi
      else echo "STUB    $crate (no public API yet)"; fi
    done
    echo; echo "# doc references to fuzz targets"
    grep -rhoE 'covered by the `[a-z0-9_]+` fuzz target' crates | sed -E 's/.*`(.*)`.*/\1/' | sort -u | while read -r t; do
      if echo "$targets" | grep -qx "$t"; then echo "OK      $t"; else echo "MISSING $t (referenced in docs, not in any fuzz manifest)"; fi
    done
  } > "$OUT/fuzz-coverage.txt"
  if grep -q '^MISSING' "$OUT/fuzz-coverage.txt"; then fc=FAIL; else fc=PASS; fi
  printf 'fuzz-coverage\t%s\t%s\n' "$fc" "$OUT/fuzz-coverage.txt" >> "$SUMMARY"

  if [ -f fuzz/Cargo.toml ] && nightly && cargo_has fuzz; then
    run fuzz-build cargo +nightly fuzz build
    if [ "$FUZZ_SECONDS" -gt 0 ]; then
      targets=$(cargo +nightly fuzz list 2>&1) || targets=""
      if [ -z "$targets" ]; then
        printf 'fuzz-run\tFAIL (no targets listed)\t-\n' >> "$SUMMARY"
      fi
      # Same sanitizer setting as the CI fuzz job (.github/workflows/ci.yml, "Smoke-run every
      # target"): AddressSanitizer keeps freed memory in a quarantine (256 MB by default) that
      # counts towards the RSS that -rss_limit_mb measures; while libFuzzer replays a corpus the
      # quarantine fills up whatever the target does, so a target with a large fixed footprint
      # (engine_carve: ~240 MB) ends as "out of memory" on a grown corpus although its live heap
      # is a few tens of MB. The limit is unchanged; a 64 MB quarantine still catches
      # use-after-free of recent frees.
      for t in $targets; do
        run "fuzz-run-$t" env ASAN_OPTIONS=quarantine_size_mb=64 cargo +nightly fuzz run "$t" -- -max_total_time="$FUZZ_SECONDS" -rss_limit_mb=512 -timeout=10
      done
    fi
    # The RAR worker's own fuzz workspace (D-80).
    if [ -f crates/av-rar-worker/fuzz/Cargo.toml ]; then
      run fuzz-build-rar cargo +nightly fuzz build --fuzz-dir crates/av-rar-worker/fuzz
      if [ "$FUZZ_SECONDS" -gt 0 ]; then
        for t in $(cargo +nightly fuzz list --fuzz-dir crates/av-rar-worker/fuzz 2>/dev/null); do
          run "fuzz-run-$t" env ASAN_OPTIONS=quarantine_size_mb=64 cargo +nightly fuzz run --fuzz-dir crates/av-rar-worker/fuzz "$t" -- -max_total_time="$FUZZ_SECONDS" -rss_limit_mb=512 -timeout=10
        done
      fi
    fi
  else skip fuzz-build "nightly toolchain or cargo-fuzz missing"; fi

  if [ "$SANITIZERS" -eq 1 ] && nightly; then
    # ASan+UBSan for C/C++ compiled through the cc crate, ASan for Rust. Linux host only.
    # --no-fail-fast: one failing test binary must not hide the rest of the workspace.
    run rust-test-asan env RUSTFLAGS="-Zsanitizer=address" RUSTDOCFLAGS="-Zsanitizer=address" \
      CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
      CXXFLAGS="-fsanitize=address,undefined -fno-sanitize=vptr -fno-omit-frame-pointer" \
      CARGO_TARGET_DIR="$ROOT/target/asan" \
      cargo +nightly test --workspace --lib --tests --no-fail-fast --target x86_64-unknown-linux-gnu \
      -- --skip memscan_acceptance_dev_backend
    # D-243: the memory-scanner acceptance needs a complete scan of the simulator process; built
    # with ASan, that process maps the sanitizer's shadow memory (256 MB and 14 TB regions), which
    # the scanner correctly reports as over its region cap (Partial). The test runs uninstrumented
    # in `cargo test --workspace` and in CI (Linux and Windows); only this stage skips it.
  elif [ "$SANITIZERS" -eq 1 ]; then skip rust-test-asan "nightly toolchain missing"; fi
fi

# ---------------------------------------------------------------- C / C++ (first-party)
if [ -n "$FIRST_PARTY_C" ]; then
  if have cppcheck; then
    run c-cppcheck cppcheck --enable=warning,style,performance,portability --error-exitcode=1 --inline-suppr --quiet $FIRST_PARTY_C
  else skip c-cppcheck "cppcheck not installed"; fi
  if have clang-tidy; then
    run c-clang-tidy clang-tidy --quiet -checks='-*,bugprone-*,cert-*,clang-analyzer-*,performance-*' --warnings-as-errors='*' $FIRST_PARTY_C -- -Wall -Wextra
  else skip c-clang-tidy "clang-tidy not installed"; fi
else
  skip c-first-party "no first-party C/C++ files"
fi

# ---------------------------------------------------------------- vendored C/C++ (informational)
VENDOR=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/unrar_sys-*/vendor/unrar 2>/dev/null | sort -V | tail -1)
if [ "$QUICK" -eq 1 ]; then skip vendor-unrar-cppcheck "--quick"
elif [ -z "$VENDOR" ]; then skip vendor-unrar-cppcheck "unrar_sys sources not found in the cargo registry"
elif ! have cppcheck; then skip vendor-unrar-cppcheck "cppcheck not installed"
else
  cppcheck -j "$(nproc)" --enable=warning,portability --quiet -DRARDLL -DRAR_SMP -D_UNIX -DLITTLE_ENDIAN \
    --suppress=missingIncludeSystem "$VENDOR" > "$OUT/vendor-unrar-cppcheck.log" 2>&1
  printf 'vendor-unrar-cppcheck\tINFO (%s findings)\t%s\n' "$(grep -c ': \(warning\|error\|portability\)' "$OUT/vendor-unrar-cppcheck.log" || true)" "$OUT/vendor-unrar-cppcheck.log" >> "$SUMMARY"
fi

# ---------------------------------------------------------------- licensing (D-63)
# Every file needs licence + copyright information (SPDX header or REUSE.toml).
if have reuse; then run reuse-lint reuse lint; else skip reuse-lint "reuse not installed"; fi

# ---------------------------------------------------------------- other files
if have actionlint; then run yaml-actionlint actionlint; else skip yaml-actionlint "actionlint not installed"; fi
if have taplo; then run toml-taplo taplo fmt --check; else skip toml-taplo "taplo not installed"; fi
if have markdownlint; then run md-markdownlint markdownlint '**/*.md' --ignore target; else skip md-markdownlint "markdownlint not installed"; fi

# ---------------------------------------------------------------- test integrity (CLAUDE.md §5)
# Inventory for the manual review: tests that are ignored or expected to panic, CI steps allowed to
# fail, and the test diff since the base (AUDIT_BASE, default: the previous audit's commit if
# recorded, else HEAD~20). Weakened tests are a High finding unless intentionally documented.
{
  base="${AUDIT_BASE:-$(git rev-parse -q --verify HEAD~20 || git rev-list --max-parents=0 HEAD | tail -1)}"
  echo "# base: $base"
  echo "# test counts: #[test] $(git grep -c '#\[test\]' -- 'crates' 'fuzz' | awk -F: '{s+=$NF} END {print s+0}')," \
       "#[ignore] $(git grep -c '#\[ignore' -- 'crates' | awk -F: '{s+=$NF} END {print s+0}')"
  echo "# ignored / should_panic tests (each must say why)"
  git grep -n -E '#\[(ignore|should_panic)' -- crates || true
  echo "# CI steps allowed to fail"
  git grep -n 'continue-on-error' -- .github || true
  echo "# removed test functions / assertion lines, commit by commit since the base"
  echo "# (per commit, so a weakening in an intermediate commit is not hidden by a wide diff)"
  git log -p --reverse --format='@@COMMIT %h %s' "$base"..HEAD -- crates fuzz .github \
    | awk '/^@@COMMIT /{c=substr($0,10); next}
           /^-[^-]/ && /(#\[test\]|#\[ignore|assert|fn [a-z0-9_]+\(\)|continue-on-error)/ {
             if (c != last) { print "== " c; last = c } print }' || true
  echo "# merge commits: lines changed while resolving (combined diff; plain git log -p hides these)"
  git log -p --merges --diff-merges=dense-combined --reverse --format='@@COMMIT %h %s' "$base"..HEAD -- crates fuzz .github \
    | awk '/^@@COMMIT /{c=substr($0,10); next}
           /^(- |-\+| -|\+-|--)/ && !/^(--- |-- )/ && /(#\[test\]|#\[ignore|assert|fn [a-z0-9_]+\(\)|continue-on-error)/ {
             if (c != last) { print "== " c; last = c } print }' || true
} > "$OUT/test-integrity.txt" 2>&1
printf 'test-integrity\tINFO (review manually)\t%s\n' "$OUT/test-integrity.txt" >> "$SUMMARY"

# ---------------------------------------------------------------- malware-safety checks
{
  echo "# files that look like executables/archives committed to git (must be none or justified)"
  git ls-files -z | while IFS= read -r -d '' f; do
    [ -e "$f" ] || continue
    if [ ! -r "$f" ]; then echo "BINARY  $f (unreadable — check manually)"; continue; fi
    magic=$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')
    # MZ, ELF, ZIP (local/empty/spanned), RAR, 7z, gzip, CAB, OLE/CFB (MSI, legacy Office)
    case "$magic" in
      4d5a*|7f454c46|504b0304|504b0506|504b0708|52617221|377abcaf|1f8b*|4d534346|d0cf11e0)
        echo "BINARY  $f ($magic)";;
    esac
  done
  echo "# literal EICAR string in tracked files (must be none; assemble at run time)"
  needle="EICAR-STANDARD-""ANTIVIRUS-TEST-FILE"   # split so this script does not match itself
  git grep -n "$needle" -- . || true
} > "$OUT/malware-safety.txt"
if grep -qE '^BINARY|EICAR-STANDARD-ANTIVIRUS' "$OUT/malware-safety.txt"; then ms=FAIL; else ms=PASS; fi
printf 'malware-safety\t%s\t%s\n' "$ms" "$OUT/malware-safety.txt" >> "$SUMMARY"

echo
column -t -s $'\t' "$SUMMARY" 2>/dev/null || cat "$SUMMARY"
# Non-zero exit when any gate failed, so the script can be chained (pre-PR checks, CI).
if grep -qE $'\tFAIL' "$SUMMARY"; then exit 1; fi
exit 0
