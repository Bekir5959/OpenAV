# EMBER2024 golden files for `av-ml::features`

Development tooling only (D-122): thrember and its Python dependencies run once in a scratch
virtual environment **outside the repository**; their outputs are committed under
`crates/av-ml/tests/golden/`. No build, test or CI step needs Python. Nothing here is shipped.

| File | Purpose |
|---|---|
| `thrember_golden.py` | Produces the goldens (`extract`, `vectorize`, `ember` subcommands). Re-executes itself with `PYTHONHASHSEED=0` and NumPy's AVX-512 dispatch disabled, and refuses to run if NumPy's `log2` differs from the C library's. |
| `requirements.txt` | The exact package versions the committed goldens were produced with. |
| `make_vectorize_cases.py` | Writes `tests/golden/vectorize_cases.jsonl` (hand-written vectorizer edge cases). |
| `gen_ordlookup.py` | Regenerates the pefile `ordlookup` tables in `crates/av-ml/src/features/pefile_tables.rs`. |
| `gen_arm_log_tables.py` | Regenerates the `log`/`log2`/`log2f` tables in `crates/av-ml/src/features/arm_log.rs` from ARM optimized-routines. |

## Reproducing the goldens

```sh
# Scratch environment outside the repository (any directory), Linux x86-64, glibc.
python3 -m venv /tmp/ember-venv
/tmp/ember-venv/bin/pip install -r tools/ember-golden/requirements.txt
git clone https://github.com/FutureComputing4AI/EMBER2024 /tmp/EMBER2024
git -C /tmp/EMBER2024 checkout 0ef753e81d98bf209f71b03cd331dfc190b5b54d
F=/tmp/EMBER2024/src/thrember/features.py   # loaded directly; its package __init__ needs lightgbm

# 1. Extraction goldens: generated corpus (no real samples), thrember raw features + vector hashes.
cargo run -p av-ml --example ember_corpus -- /tmp/ember-corpus
/tmp/ember-venv/bin/python tools/ember-golden/thrember_golden.py extract "$F" /tmp/ember-corpus \
    crates/av-ml/tests/golden/extraction.json

# 2. Vectorizer edge cases.
python3 tools/ember-golden/make_vectorize_cases.py > crates/av-ml/tests/golden/vectorize_cases.jsonl
/tmp/ember-venv/bin/python tools/ember-golden/thrember_golden.py vectorize "$F" \
    crates/av-ml/tests/golden/vectorize_cases.jsonl crates/av-ml/tests/golden/vectorize_cases.json

# 3. EMBER2024 lines: only hashes are committed; the dataset stays in the git-ignored /data.
curl -L -o data/challenge.zip https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/challenge.zip
/tmp/ember-venv/bin/python tools/ember-golden/thrember_golden.py ember "$F" data/challenge.zip \
    crates/av-ml/tests/golden/ember_challenge.json --every 16
cargo test -p av-ml --test ember_parity -- --ignored   # needs data/challenge.zip
```

`oscrypto` 1.3.0 (a signify dependency) cannot detect OpenSSL 3.0.10+ version strings; the
requirements pin the upstream fix (git commit). `thrember_golden.py ember --full <dir>` also
writes the complete vectors (for diagnosis; keep them in `/data`), and `--every 1` together with
`AV_EMBER_GOLDEN=<file>` checks all 6,315 lines.
