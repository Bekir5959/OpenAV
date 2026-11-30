#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
"""Print the pefile ordlookup tables of crates/av-ml/src/features/pefile_tables.rs.

    python3 gen_ordlookup.py <site-packages>/ordlookup >> pefile_tables.rs   (pefile 2024.8.26)
"""
import importlib.util, sys, os
base = sys.argv[1]  # site-packages/ordlookup
out = []
for mod in ("oleaut32", "ws2_32", "wsock32"):
    spec = importlib.util.spec_from_file_location(mod, os.path.join(base, mod + ".py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    items = sorted(m.ord_names.items())
    out.append(f"/// `{mod}.dll` ordinal names ({len(items)} entries, sorted by ordinal).")
    out.append(f"pub(crate) const {mod.upper()}: &[(u16, &str)] = &[")
    for k, v in items:
        assert 0 <= k < 65536
        out.append(f"    ({k}, \"{v.decode()}\"),")
    out.append("];\n")
print("\n".join(out))
