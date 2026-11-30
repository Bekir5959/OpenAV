#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
"""Write crates/av-ml/tests/golden/vectorize_cases.jsonl (hand-written vectorizer edge cases).

    python3 make_vectorize_cases.py > crates/av-ml/tests/golden/vectorize_cases.jsonl
"""

import json, random, sys
random.seed(20261130)

def base():
    return {
        "general": {"size": 4096, "entropy": 5.25, "is_pe": 1, "start_bytes": [77, 90, 144, 0]},
        "histogram": [16] * 256,
        "byteentropy": [0] * 240 + [256] * 16,
        "strings": {"numstrings": 3, "avlength": 7.333333333333333, "printabledist": [0] * 96,
                    "printables": 22, "entropy": 3.75, "string_counts": {"file": 1, "url": 2}},
        "header": {
            "coff": {"timestamp": 1700000000, "machine": "IMAGE_FILE_MACHINE_AMD64", "number_of_sections": 3,
                     "number_of_symbols": 0, "sizeof_optional_header": 240, "pointer_to_symbol_table": 0,
                     "characteristics": ["EXECUTABLE_IMAGE", "LARGE_ADDRESS_AWARE"]},
            "optional": {k: 0 for k in [
                "magic", "major_image_version", "minor_image_version", "major_linker_version",
                "minor_linker_version", "major_operating_system_version", "minor_operating_system_version",
                "major_subsystem_version", "minor_subsystem_version", "sizeof_code", "sizeof_headers",
                "sizeof_image", "sizeof_initialized_data", "sizeof_uninitialized_data", "sizeof_stack_reserve",
                "sizeof_stack_commit", "sizeof_heap_reserve", "sizeof_heap_commit", "address_of_entrypoint",
                "base_of_code", "base_of_data", "image_base", "section_alignment", "checksum",
                "number_of_rvas_and_sizes"]} | {"subsystem": "IMAGE_SUBSYSTEM_WINDOWS_GUI", "dll_characteristics": []},
            "dos": {k: 0 for k in ["e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc",
                                    "e_ss", "e_sp", "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid",
                                    "e_oeminfo", "e_lfanew"]},
        },
        "section": {"entry": ".text", "sections": [], "overlay": {"size": 0, "size_ratio": 0, "entropy": 0}},
        "imports": {}, "exports": [], "datadirectories": [], "richheader": [],
        "authenticode": {"num_certs": 0, "self_signed": 0, "empty_program_name": 0, "no_countersigner": 0,
                         "parse_error": 0, "chain_max_depth": 0, "latest_signing_time": 0, "signing_time_diff": 0},
        "pefilewarnings": [],
    }

def sec(name, size, entropy, vsize, props):
    return {"name": name, "size": size, "entropy": entropy, "vsize": vsize,
            "size_ratio": size / 4096, "vsize_ratio": size / max(vsize, 1), "props": props}

cases = []

# 1. Many equally named sections: float sums of >16 entries in one hash column.
c = base()
c["section"]["sections"] = [sec(".a", random.randrange(0, 1 << 20), random.random() * 8,
                                random.randrange(0, 1 << 20), ["MEM_READ", "MEM_EXECUTE"]) for _ in range(40)]
c["section"]["sections"] += [sec(f"s{i}", 512 * i, random.random() * 8, 300 * i, ["MEM_WRITE"]) for i in range(30)]
c["section"]["entry"] = ""
cases.append(c)

# 2. Unicode names, lower-casing in imports and sections.
c = base()
c["section"]["sections"] = [sec("ÄBÇ", 512, 1.5, 100, ["CNT_CODE"]), sec("", 0, 0.0, 0, []), sec("ΣΑΣ", 1024, 7.9, 2048, [])]
c["section"]["entry"] = "äbç"
c["imports"] = {"KERNEL32.DLL": ["A", "B"], "kernel32.dll": ["C"], "ÜBER.dll": ["x" * 50], "user32.dll": []}
c["exports"] = [f"Export{i}" for i in range(300)] + ["ordinal7"]
cases.append(c)

# 3. Huge counts (float32 rounding of the normalisation sums) and big header values.
c = base()
c["histogram"] = [random.randrange(0, 1 << 26) for _ in range(256)]
c["byteentropy"] = [random.randrange(0, 1 << 25) if random.random() < 0.3 else 0 for _ in range(256)]
c["general"]["size"] = sum(c["histogram"])
c["header"]["optional"]["image_base"] = (1 << 64) - 1
c["header"]["optional"]["sizeof_stack_reserve"] = (1 << 53) + 1
c["header"]["coff"]["timestamp"] = 4294967295
c["header"]["coff"]["machine"] = "IMAGE_FILE_MACHINE_NOT_A_MACHINE"
c["header"]["optional"]["subsystem"] = "IMAGE_SUBSYSTEM_XBOX"
c["header"]["optional"]["dll_characteristics"] = ["GUARD_CF", "NX_COMPAT", "UNKNOWN_FLAG"]
c["strings"]["printabledist"] = [random.randrange(0, 1 << 25) for _ in range(96)]
c["strings"]["printables"] = sum(c["strings"]["printabledist"])
cases.append(c)

# 4. Header values just below 2^63 (int64 path with float32 rounding) and odd-length Rich data.
c = base()
c["header"]["optional"]["image_base"] = (1 << 63) - 1
c["header"]["optional"]["sizeof_heap_reserve"] = (1 << 62) + 12345
c["richheader"] = [16777216 + 1, 3, 0, 0, 7, 0, 123456789, 99, 5]
c["datadirectories"] = [{"has_relocs": 1, "has_dynamic_relocs": 1},
                        {"name": "EXPORT", "size": 12, "virtual_address": 4096},
                        {"name": "IMPORT", "size": 40, "virtual_address": 8192},
                        {"name": "RESOURCE", "size": 4294967295, "virtual_address": 4294967295}]
c["authenticode"] = {"num_certs": 2, "self_signed": 1, "empty_program_name": 1, "no_countersigner": 0,
                     "parse_error": 0, "chain_max_depth": 4, "latest_signing_time": 1717171717.123456,
                     "signing_time_diff": -1234.5}
c["pefilewarnings"] = ["Byte 0x...", "...Assuming corrupt.", "Too many sections..."]
cases.append(c)

# 5. A non-PE record (thrember's empty groups) with float printabledist (no strings).
c = base()
for k in ("header", "section", "authenticode"):
    c[k] = {}
c["general"]["is_pe"] = 0
c["strings"] = {"numstrings": 0, "avlength": 0, "printabledist": [0.0] * 96, "printables": 0,
                "entropy": 0, "string_counts": {}}
cases.append(c)

# 6. Only the flags element in the data directories; section with overlay only.
c = base()
c["datadirectories"] = [{"has_relocs": 0, "has_dynamic_relocs": 1}]
c["section"] = {"entry": "", "sections": [], "overlay": {"size": 100, "size_ratio": 0.0244140625, "entropy": 6.5}}
cases.append(c)

# REUSE-IgnoreStart
sys.stdout.write("# SPDX-License-Identifier: AGPL-3.0-or-later\n")
sys.stdout.write("# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>\n")
# REUSE-IgnoreEnd
sys.stdout.write("# Hand-written raw-feature records (not dataset lines) for the vectorizer edge cases.\n")
for c in cases:
    sys.stdout.write(json.dumps(c, ensure_ascii=False, separators=(",", ":")) + "\n")
