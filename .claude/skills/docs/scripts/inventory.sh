#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
# Prints the facts the docs must reflect: languages, crates, public API surface, native/FFI
# components and fuzz targets. Read-only and local.
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"; cd "$ROOT" || exit 2

echo "## Tracked files by extension"
git ls-files | sed -E 's/.*\.([^./]+)$/\1/;t;s/.*/(none)/' | sort | uniq -c | sort -rn

echo; echo "## First-party non-Rust source files"
git ls-files | grep -E '\.(c|h|cc|cpp|cxx|hpp|hh|py|js|ts|go|cs|ps1|sh|bat|cmd|asm|s|S|java|kt|swift|zig)$' | grep -v '^\.claude/' || echo "(none)"

echo; echo "## Build systems"
git ls-files | grep -E '(^|/)(Cargo\.toml|build\.rs|CMakeLists\.txt|Makefile|meson\.build|.*\.vcxproj|package\.json|pyproject\.toml|go\.mod)$' | sed 's/^/  /'

echo; echo "## Workspace crates (name, kind, description)"
for m in crates/*/Cargo.toml; do
  d=$(dirname "$m"); n=$(basename "$d")
  kind=lib; [ -f "$d/src/main.rs" ] && kind=bin; grep -q cdylib "$m" && kind=cdylib
  desc=$(grep -m1 '^description' "$m" | sed -E 's/description = "(.*)"/\1/')
  printf '  %-16s %-7s %s\n' "$n" "$kind" "$desc"
done

echo; echo "## Native code and FFI in the dependency graph"
cargo tree --workspace --target all --prefix none 2>/dev/null | grep -oE '^[A-Za-z0-9_-]+[-_]sys v[0-9.]+' | sort -u | sed 's/^/  sys: /'
for t in cc cmake bindgen; do cargo tree --workspace --target all -i "$t" -e build --prefix none 2>/dev/null | sed "s/^/  [$t] /"; done
grep -rn --include='*.rs' -E 'extern "(C|system)"|no_mangle|export_name' crates 2>/dev/null | sed 's/^/  first-party: /' || true

echo; echo "## Fuzz targets"
grep -E '^name = ' fuzz/Cargo.toml 2>/dev/null | tail -n +2 | sed 's/^/  /'

echo; echo "## Public items per crate (count)"
for d in crates/*/src; do
  printf '  %-16s %s\n' "$(basename "$(dirname "$d")")" "$(grep -rhE '^\s*pub (fn|struct|enum|trait|type|const|mod|use)' "$d" | wc -l)"
done
