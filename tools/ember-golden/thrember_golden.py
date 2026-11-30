#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
"""Produce the av-ml EMBER2024 feature-v3 golden files with thrember (development tool only).

thrember is never a build or test dependency: this script runs once in a scratch virtual
environment and its outputs are committed under crates/av-ml/tests/golden/. See README.md.

    extract   <thrember features.py> <corpus dir> <out.json>
        thrember raw features + vector hashes (whole and per group) of every file written by
        `cargo run -p av-ml --example ember_corpus -- <corpus dir>` (generated PEs only).
    vectorize <thrember features.py> <cases.jsonl> <out.json>
        thrember vectors of hand-written raw-feature records (our own fixtures).
    ember     <thrember features.py> <challenge.zip> <out.json> [--every N] [--full DIR]
        SHA-256 of every N-th EMBER2024 challenge line and of its thrember vector (whole and per
        group). Only hashes are written; the dataset lines never enter the repository. --full
        writes the complete vectors to DIR (keep it in the git-ignored /data) for diagnosis.
"""

import os
import sys

# NumPy's AVX-512 (SVML) log2 differs from the C library in the last bit; the reference
# semantics are the C library's (D-121). Python's hash seed is fixed so set iteration in
# thrember's warning normalisation is reproducible. Both must be set before the interpreter
# and NumPy start, so the script re-executes itself once.
_ENV = {
    "PYTHONHASHSEED": "0",
    "NPY_DISABLE_CPU_FEATURES": "X86_V4 AVX512_ICL AVX512_SPR",
}
if any(os.environ.get(k) != v for k, v in _ENV.items()):
    env = dict(os.environ)
    env.update(_ENV)
    os.execve(sys.executable, [sys.executable, "-I", *sys.argv], env)

import argparse  # noqa: E402
import ctypes  # noqa: E402
import ctypes.util  # noqa: E402
import hashlib  # noqa: E402
import importlib.metadata  # noqa: E402
import importlib.util  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import zipfile  # noqa: E402

import numpy as np  # noqa: E402

THREMBER_COMMIT = "0ef753e81d98bf209f71b03cd331dfc190b5b54d"
GROUPS = [
    ("general", 7), ("histogram", 256), ("byteentropy", 256), ("strings", 177),
    ("header", 74), ("section", 224), ("imports", 1282), ("exports", 129),
    ("datadirectories", 34), ("richheader", 33), ("authenticode", 8), ("pefilewarnings", 88),
]


def load_thrember(path):
    """thrember's features.py without its package __init__ (which needs lightgbm/polars)."""
    spec = importlib.util.spec_from_file_location("thrember_features", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_log2_is_libm():
    libm = ctypes.CDLL(ctypes.util.find_library("m"))
    libm.log2f.restype = ctypes.c_float
    libm.log2f.argtypes = [ctypes.c_float]
    libm.log2.restype = ctypes.c_double
    libm.log2.argtypes = [ctypes.c_double]
    x32 = (np.arange(1, 20001, dtype=np.float32) / np.float32(20011))
    x64 = np.arange(1, 20001, dtype=np.float64) / 20011.0
    ok32 = all(np.log2(v) == np.float32(libm.log2f(float(v))) for v in x32)
    ok64 = all(np.log2(v) == libm.log2(float(v)) for v in x64)
    if not (ok32 and ok64):
        sys.exit("numpy log2 differs from the C library; check NPY_DISABLE_CPU_FEATURES")


def versions():
    out = {"thrember_commit": THREMBER_COMMIT, "python": sys.version.split()[0]}
    for pkg in ("numpy", "scipy", "scikit-learn", "pefile", "signify", "asn1crypto", "oscrypto"):
        out[pkg] = importlib.metadata.version(pkg)
    out["env"] = _ENV
    return out


def f32_bits(v):
    return struct.unpack("<I", struct.pack("<f", float(v)))[0]


def sparse(vec):
    """Non-zero entries (by bit pattern, so -0.0 is kept) as [index, f32 bits]."""
    return [[i, f32_bits(v)] for i, v in enumerate(vec) if f32_bits(v) != 0]


def vec_sha256(vec):
    return hashlib.sha256(np.asarray(vec, dtype="<f4").tobytes()).hexdigest()


def group_hashes(vec):
    out, start = [], 0
    for _, dim in GROUPS:
        out.append(vec_sha256(vec[start:start + dim])[:16])
        start += dim
    return out


def cmd_extract(args):
    thr = load_thrember(args.features)
    extractor = thr.PEFeatureExtractor()
    cases = {}
    for name in sorted(os.listdir(args.input)):
        with open(os.path.join(args.input, name), "rb") as f:
            data = f.read()
        raw = extractor.raw_features(data)
        # Round-trip through JSON exactly as the dataset was written.
        raw = json.loads(json.dumps(raw))
        vec = extractor.process_raw_features(raw)
        cases[name] = {
            "sha256": raw["sha256"],
            "raw": raw,
            "vector_sha256": vec_sha256(vec),
            "groups": group_hashes(vec),
        }
    write(args.output, {"versions": versions(), "dim": int(extractor.dim), "cases": cases})


def cmd_vectorize(args):
    thr = load_thrember(args.features)
    extractor = thr.PEFeatureExtractor()
    cases = []
    with open(args.input, "rb") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(b"#"):
                continue
            raw = json.loads(line)
            vec = extractor.process_raw_features(raw)
            cases.append({"line_sha256": hashlib.sha256(line).hexdigest(), "vector": sparse(vec)})
    write(args.output, {"versions": versions(), "cases": cases})


def cmd_ember(args):
    thr = load_thrember(args.features)
    extractor = thr.PEFeatureExtractor()
    archive = zipfile.ZipFile(args.input)
    lines, errors, index = [], [], 0
    full = {}
    for info in archive.infolist():
        if info.is_dir():
            continue
        with archive.open(info) as f:
            for line in f:
                line = line.rstrip(b"\r\n")
                if index % args.every == 0:
                    digest = hashlib.sha256(line).hexdigest()
                    try:
                        vec = extractor.process_raw_features(json.loads(line))
                    except Exception as e:  # thrember itself fails on this line
                        errors.append({"line_sha256": digest, "error": type(e).__name__})
                    else:
                        lines.append({
                            "line_sha256": digest,
                            "vector_sha256": vec_sha256(vec),
                            "groups": group_hashes(vec),
                        })
                        if args.full:
                            full[digest] = sparse(vec)
                index += 1
    sha = hashlib.sha256(open(args.input, "rb").read()).hexdigest()
    write(args.output, {
        "versions": versions(),
        "source": {"file": os.path.basename(args.input), "sha256": sha, "lines": index,
                   "every": args.every},
        "lines": lines,
        "thrember_errors": errors,
    })
    if args.full:
        os.makedirs(args.full, exist_ok=True)
        write(os.path.join(args.full, "ember_full_vectors.json"), full)


def write(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, separators=(",", ":"), sort_keys=True)
        f.write("\n")


def main():
    check_log2_is_libm()
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("extract", "vectorize", "ember"):
        s = sub.add_parser(name)
        s.add_argument("features", help="path to thrember's src/thrember/features.py")
        s.add_argument("input")
        s.add_argument("output")
        if name == "ember":
            s.add_argument("--every", type=int, default=16)
            s.add_argument("--full", default=None)
    args = p.parse_args()
    {"extract": cmd_extract, "vectorize": cmd_vectorize, "ember": cmd_ember}[args.cmd](args)


if __name__ == "__main__":
    main()
