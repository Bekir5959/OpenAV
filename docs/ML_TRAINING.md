# Training and testing the static ML model on your own machine

This guide is for retraining the Phase 7 static model (`models/openav-static-*.oavm`) on a local
workstation with more data, more memory or more rounds than the cloud build environment allowed,
and for testing the result before it replaces the committed models. It is written to be followed
by a person or by an AI coding session working in a clone of this repository; the last section is
a checklist for the latter.

Background: `docs/ML_REPORT.md` (data, parameters and results of the committed models),
`docs/PHASE7_PLAN.md`, `docs/PHASE7_FEATURES.md`, decisions D-120..D-128 in `docs/DECISIONS.md`.

## 1. What you need

| Item | Notes |
|---|---|
| Rust | The toolchain pinned in `rust-toolchain.toml` (rustup installs it automatically). Windows (MSVC) and Linux both work. `perpetual` needs `RUSTC_BOOTSTRAP=perpetual`, which `.cargo/config.toml` already sets for that one crate (D-125); do not set `RUSTFLAGS`. |
| Disk | Training archives 18.2 GB (`Win32_train.zip` 12.3 GB, `Win64_train.zip` 5.9 GB), test archives 3.8 GB, `challenge.zip` 32 MB. Pools: 10,284 bytes per kept sample (all 2.08 M distinct training samples = 21.4 GB). A training archive can be deleted once its pool exists. |
| Memory | See §4. The committed models were trained on 4 cores / 15 GB RAM with 300,000 rows. |
| Time | About 20 minutes per 1,000 trees at 300,000 rows on 4 cores; grows roughly linearly with rows and rounds. |

Everything goes into the git-ignored `data/` directory. **Never commit data, pools or trainer dumps.**
Only the model files (`models/*.oavm`, our own artefacts) and the report are committed.

## 2. Download EMBER2024

EMBER2024 (Apache-2.0) is on Hugging Face as `joyce8/EMBER2024`. Download only the PE archives:

```sh
mkdir -p data
for f in Win32_train Win64_train Win32_test Win64_test challenge; do
  curl -L -C - --retry 5 -o "data/$f.zip" \
    "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/$f.zip"
done
sha256sum data/*.zip      # Windows PowerShell: Get-FileHash data\*.zip
```

Compare the SHA-256 values with the table in `docs/ML_REPORT.md` ("Data"). `curl -C -` resumes an
interrupted download. On Windows use `curl.exe` (built in since Windows 10).

## 3. Build

```sh
cargo build --release -p av-train
```

The binary is `target/release/av-train` (`av-train.exe` on Windows). Release builds stay on the
x86-64-v1 baseline; never add `target-cpu=native`.

## 4. Stage 1: pools (`av-train sample`)

Stage 1 streams one archive, removes the duplicate copies of every sample (EMBER2024 lists each
sample twice, D-126), counts the strata (file type × week × label) and keeps a seeded random
fraction of the distinct samples, already vectorized, in a pool file.

```sh
target/release/av-train sample --input data/Win32_train.zip --output data/pool_win32.bin \
  --rate-ppm 1000000 --seed 2024 --threads 8
target/release/av-train sample --input data/Win64_train.zip --output data/pool_win64.bin \
  --rate-ppm 1000000 --seed 2024 --threads 8
```

`--rate-ppm` is the kept fraction in parts per million: 1,000,000 keeps every distinct sample
(1.56 M Win32 + 0.52 M Win64), 200,000 (the committed run) keeps 20 %. Each pool has a
`<pool>.json` summary. After a pool is written, its archive is no longer needed for training.

## 5. Stage 2: train (`av-train train`)

```sh
target/release/av-train train \
  --pool data/pool_win32.bin --pool data/pool_win64.bin \
  --rows 1000000 --validation-rows 50000 \
  --budget 1.0 --seed 2024 --threads 8 --memory-limit-gb 12 \
  --iteration-limit 3000 --timeout-s 36000 \
  --test data/Win32_test.zip --test data/Win64_test.zip --challenge data/challenge.zip \
  --out-dir data/candidate --work-dir data/candidate --prefix openav-static-v2
```

Write candidates to `data/…` first, not to `models/`; copy a model into `models/` only after §6.

| Option | Meaning |
|---|---|
| `--rows` | Size of the proportional stratified training sample drawn from the pools (must not exceed what the pools hold minus the validation rows). |
| `--validation-rows` | Disjoint rows used to compare candidates. **Choose parameters on validation numbers, never on the test archives.** |
| `--budget` | perpetual's single quality knob (the committed models: 1.0; 0.5 was faster but worse and once diverged numerically, `docs/ML_REPORT.md`). |
| `--memory-limit-gb` | perpetual's histogram arena; the training matrix comes **on top**. Keep it well below the free memory: perpetual also sizes trees by the free memory it measures at start, so a limit below the free memory makes reruns byte-identical. |
| `--iteration-limit` | Boosting rounds (trees). The committed main model hit 1,000; more rounds probably help. |
| `--timeout-s` | Per-model time limit. |

**Memory estimate** (rough; check with a small run first): the main training matrix is
`rows × 2,568 × 8` bytes (20.5 KB per row), the monotone matrix `rows × 1,368 × 8` bytes, plus the
memory limit and a few GB of overhead.

| RAM | Suggested `--rows` / `--memory-limit-gb` (estimate) |
|---|---|
| 16 GB | 300,000 / 4–7 (the committed run) |
| 32 GB | ~800,000 / 8 |
| 64 GB | ~1,800,000 / 12 |
| 96 GB+ | all ~2,000,000 distinct training rows / 16 |

The run prints validation and test ROC AUC, TPR at FPR 1 % / 0.1 % / 0.01 % with their margin
thresholds, the challenge-set detection rate, training times, model sizes and the result of the
cross-check (our evaluator must reproduce perpetual's margins bit for bit on every test row; a
single differing bit fails the run). The full report is written to the work directory.

The model loader rejects files above 256 MiB, more than 100,000 trees, 1,048,576 nodes per tree
or depth 32,768 (D-124, raised by D-129 so larger local models fit; they are safety bounds, not
size targets — a model of hundreds of MB would also slow every scan and the update channel). A run whose export is rejected (for example a diverged leaf value) is a failed
candidate, not something to work around by loosening the loader.

## 6. Test a candidate

1. **Compare on validation numbers** with the committed models (`docs/ML_REPORT.md`, "Parameter
   choice"). Then look at the test and challenge numbers once.
2. **Unit and parity tests** (fast):

   ```sh
   cargo test -p av-ml -p av-train
   cargo test -p av-ml --test ember_parity -- --ignored   # needs data/challenge.zip
   ```

3. **Load and score real files** with the candidate. The engine stage `Ml` (Phase 7 WP D, D-130)
   runs the two models compiled into `av-scan` (`crates/av-scan/src/ml.rs`, `include_bytes!` of
   `models/openav-static-v1-main.oavm` and `-monotone.oavm`). To try a candidate, copy it over
   those file names in a local branch (or point the two `include_bytes!` paths at the new names),
   update the thresholds (step 5), rebuild, and run
   `cargo run --release -p av-cli -- scan <dir> --format jsonl`; each PE record carries an `ml`
   field (`main_margin`, `monotone_margin`, `band`) and any `ML-MALWARE-*` signal.
4. **False-positive check on Windows** (the acceptance criterion, D-45): scan
   `C:\Windows\System32` (and, ideally, `C:\Program Files`) with the candidate, as the CI step
   "System32 false-positive calibration" in `.github/workflows/ci.yml` does. It must stay
   **0 Malicious / 0 Suspicious**. Also scan your own clean software folders; any `Ml` hit on a
   clean file is a finding to report with the file's name and margin (never commit the file).
5. **Thresholds.** The `Ml` signal thresholds are margins chosen for target false-positive rates
   on the test split (D-131): `ML-MALWARE-HIGH` = main at FPR 0.01 % **and** monotone at FPR 1 %,
   `ML-MALWARE-MEDIUM` = main at FPR 0.1 %. A new model has different margins. Recompute them:

   ```sh
   target/release/av-train calibrate \
     --main data/candidate/openav-static-v2-main.oavm \
     --monotone data/candidate/openav-static-v2-monotone.oavm \
     --test data/Win32_test.zip --test data/Win64_test.zip --challenge data/challenge.zip \
     --report data/candidate/calibration.json
   ```

   (`--high-main-fpr`, `--high-monotone-fpr`, `--medium-main-fpr` change the targets.) Then set
   `HIGH_MAIN_THRESHOLD`, `HIGH_MONOTONE_THRESHOLD` and `MEDIUM_MAIN_THRESHOLD` in
   `crates/av-scan/src/ml.rs` to the printed values and update the tests there that pin the
   model SHA-256 values and the thresholds. The scores (`HIGH_SCORE` 40, `MEDIUM_SCORE` 15, D-132)
   are policy, not model-specific; change them only with a decision.

Never execute a sample, never add real malware to the repository, and never upload files from
your machine anywhere (`docs/PRIVACY.md`).

## 7. Replace the committed models

1. Copy the chosen files into `models/` (keep the `openav-static-v<N>-main.oavm` /
   `-monotone.oavm` naming; a new version number when the training data or parameters change).
2. Update `docs/ML_REPORT.md`: data files and SHA-256 values, pool rate, rows, all parameters, the
   candidate table, test/challenge results, model sizes and SHA-256 values, machine (cores/RAM,
   no personal details) and wall time.
3. Update the thresholds (§6 step 5) and record a decision in `docs/DECISIONS.md` (append; new
   number).
4. Run the full check list of `CLAUDE.md` §4 and the Windows CI (System32 calibration must stay
   0/0) before the change is merged.

## 8. Checklist for an AI coding session

- Read `CLAUDE.md`, `docs/ML_REPORT.md` and this guide first. Everything in the repository is
  English; the repository is public, so no personal information, local paths, hardware details
  beyond "N cores / M GB RAM", or conversation content in files or commit messages.
- Work on a separate branch (for example `ml-training-v2`); commit models and report only.
- Ask before downloading more than the archives listed in §2, before deleting anything outside
  `data/`, and before long runs that could exhaust memory or disk.
- Keep `data/` out of git (`git status` must not show it). Never commit datasets, pools, trainer
  dumps or scanned files.
- Do not weaken the loader limits, the cross-check, the parity tests or the System32 calibration to
  make a candidate pass (`CLAUDE.md` §5, test integrity).
- Choose parameters on the validation sample; report test and challenge numbers as they are.
- Commit messages end with the trailers required by `CLAUDE.md` §7.
