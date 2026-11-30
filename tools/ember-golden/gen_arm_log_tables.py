#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
"""Print the Rust constant tables of crates/av-ml/src/features/arm_log.rs.

Source: ARM optimized-routines (MIT OR Apache-2.0 WITH LLVM-exception), math/scalar/ha/
{log,log2,log2f}_data.c at commit b5a21653aa4e05cc2329b5dafc9c6777756f74e6, with glibc's
configuration (LOG_TABLE_BITS 7, LOG_POLY_ORDER 6, LOG_POLY1_ORDER 12; LOG2_TABLE_BITS 6,
LOG2_POLY_ORDER 7, LOG2_POLY1_ORDER 11; LOG2F_TABLE_BITS 4, LOG2F_POLY_ORDER 4).

    python3 gen_arm_log_tables.py <optimized-routines>/math/scalar/ha > tables.rs.txt
"""

import os
import re
import sys

HEX = re.compile(r"-?0x[0-9a-fA-F.]+p[-+]?\d+")


def block(lines, start_marker, stop_markers):
    """Lines after the first line containing start_marker up to the next stop marker."""
    out, on = [], False
    for line in lines:
        if on and any(line.startswith(m) for m in stop_markers):
            break
        if on:
            out.append(line)
        if not on and start_marker in line:
            on = True
    return out


def floats(lines):
    vals = []
    for line in lines:
        code = line.split("//")[0]
        vals.extend(float.fromhex(h) for h in HEX.findall(code))
    return vals


def field(lines, name):
    for line in lines:
        if line.startswith("." + name):
            return floats([line])[0]
    raise SystemExit(f"missing {name}")


def bits(v):
    import struct
    return "0x%016x" % struct.unpack("<Q", struct.pack("<d", v))[0]


def emit(name, vals, per=1):
    print(f"pub(super) const {name}: [u64; {len(vals)}] = [")
    for i in range(0, len(vals), per):
        print("    " + ", ".join(bits(v) for v in vals[i:i + per]) + ",")
    print("];")


def main():
    base = sys.argv[1]
    read = lambda n: open(os.path.join(base, n), encoding="utf-8").read().splitlines()
    log = read("log_data.c")
    print(f"pub(super) const LN2HI: u64 = {bits(field(log, 'ln2hi'))};")
    print(f"pub(super) const LN2LO: u64 = {bits(field(log, 'ln2lo'))};")
    emit("LOG_POLY1", floats(block(log, "#elif LOG_POLY1_ORDER == 12", ["#endif"])))
    emit("LOG_POLY", floats(block(log, "#elif N == 128 && LOG_POLY_ORDER == 6", ["#elif", "#endif"])))
    # The first "#elif N == 128" block after ".tab = {" is the table.
    tab_lines = block(log[log.index(".tab = {"):], "#elif N == 128", ["#endif"])
    emit("LOG_TAB", floats(tab_lines), 2)
    l2 = read("log2_data.c")
    print(f"pub(super) const INVLN2HI: u64 = {bits(field(l2, 'invln2hi'))};")
    print(f"pub(super) const INVLN2LO: u64 = {bits(field(l2, 'invln2lo'))};")
    emit("LOG2_POLY1", floats(block(l2, "#if LOG2_POLY1_ORDER == 11", ["#endif"])))
    emit("LOG2_POLY", floats(block(l2, "#if N == 64 && LOG2_POLY_ORDER == 7", ["#endif"])))
    emit("LOG2_TAB", floats(block(l2[l2.index(".tab = {"):], "#if N == 64", ["#endif"])), 2)
    l2f = read("log2f_data.c")
    emit("LOG2F_TAB", floats(block(l2f, ".tab = {", ["  },"])), 2)
    emit("LOG2F_POLY", floats(block(l2f, ".poly = {", ["  }"])))


if __name__ == "__main__":
    main()
