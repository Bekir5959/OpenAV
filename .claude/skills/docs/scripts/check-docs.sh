#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
# Documentation checks: rustdoc builds without warnings (broken intra-doc links), every crate has
# crate-level docs, relative Markdown links resolve, and docs/comments contain no non-English
# prose (detected by a class of non-English Latin letters).
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"; cd "$ROOT" || exit 2
fail=0

echo "== rustdoc (-D warnings)"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --quiet || fail=1

echo "== crate-level docs"
for f in crates/*/src/lib.rs crates/*/src/main.rs; do
  [ -f "$f" ] || continue
  # The first lines are the SPDX licence header (D-63); the crate docs follow it.
  # awk stops at the first non-SPDX line (no SIGPIPE under pipefail on long files).
  awk '!/^\/\/ SPDX-/ { print; exit }' "$f" | grep -q '^//!' || { echo "MISSING crate docs: $f"; fail=1; }
done

echo "== relative Markdown links"
links_log=$(mktemp)
git ls-files -z '*.md' | while IFS= read -r -d '' md; do
  dir=$(dirname "$md")
  { grep -oE '\]\(([^)#:]+)(#[^)]*)?\)' "$md" || true; } | sed -E 's/\]\(([^)#]+).*/\1/' | while read -r link; do
    case "$link" in http*|mailto*) continue;; esac
    [ -e "$dir/$link" ] || [ -e "$link" ] || echo "BROKEN link in $md -> $link"
  done
done > "$links_log"
cat "$links_log"
if grep -q BROKEN "$links_log"; then fail=1; fi
rm -f "$links_log"

echo "== non-English text in docs and code comments"
if ! git ls-files -z -- '*.md' '*.rs' '*.toml' | python3 -I -c '
import sys, re
tr = re.compile("[çğıİöşüÇĞÖŞÜ]")
skip = (".claude/skills/m0", ".claude/skills/unsafe-checker/", ".claude/skills/rust-router/")
bad = 0
for path in sys.stdin.buffer.read().decode("utf-8", "replace").split("\0"):
    if not path or path.startswith(skip):
        continue
    try:
        text = open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as e:
        print(f"UNREADABLE {path}: {e}"); bad = 1; continue
    in_lisans = False
    for n, line in enumerate(text.splitlines(), 1):
        # The licence section of README.md ("## Lisans") is the one non-English text the
        # maintainer requires (D-63); it ends at the next heading.
        if path == "README.md" and line.startswith("## "):
            in_lisans = line.strip() == "## Lisans"
        if in_lisans:
            continue
        # In Rust sources only comments/docs are prose; string/char literals may hold
        # intentional non-ASCII test data (homoglyph tables, Unicode file names).
        if path.endswith(".rs"):
            idx = line.find("//")
            if idx < 0:
                continue
            line = line[idx:]
        if tr.search(line):
            print(f"NON-ENGLISH {path}:{n}: {line.strip()[:100]}"); bad = 1
sys.exit(bad)
'; then
  fail=1
fi

exit $fail
