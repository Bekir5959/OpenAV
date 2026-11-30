# Static ML report (Phase 7)

> Status (2026-11-30): the training run of Phase 7 WP B (D-125..D-128) and the engine
> integration of WP D (D-130..D-133: calibrated thresholds and scores of the `Ml` signals, model
> size, per-file latency on the x86-64-v1 baseline, a benign-PE sanity run on Linux) and the
> System32 calibration with the models on (Windows CI run 38: 0 Malicious, 0 Suspicious, no
> object in either band). Phase 7 is done.

## Training run

### Data

EMBER2024 (Hugging Face `joyce8/EMBER2024`, Apache-2.0; Joyce et al., KDD 2025), raw feature
version 3 lines vectorized by `av_ml::features::vectorize` (bit-exact with thrember, D-122).
Downloaded into the git-ignored `data/`, read as streams from the zip archives, deleted after
use; nothing of the data is in the repository. The SHA-256 values equal the Hugging Face LFS ids
and were checked after every download.

| Archive | Bytes | SHA-256 | Lines | Distinct samples (by `sha256`) | Use |
|---|---|---|---|---|---|
| `Win32_train.zip` | 12,321,281,336 | `6cf9dea847960115f65d405d38b6b09d38c87225c8288dafedf00fed2512b1d4` | 3,120,000 | 1,560,000 (52 weeks × 15,000 benign + 15,000 malicious) | training, validation |
| `Win64_train.zip` | 5,853,142,901 | `7b050100ce7bd87149bbfca442de3e02d4bf97d51251566caec2581eebe799fd` | 1,040,000 | 520,000 (52 weeks × 5,000 + 5,000) | training, validation |
| `Win32_test.zip` | 2,593,425,203 | `c05f6562dee3ace4195087be918eb00181e33bc31464c671fb5ba00c9dd5dfdb` | 720,000 | 359,994 (179,994 benign, 180,000 malicious) | test |
| `Win64_test.zip` | 1,176,459,716 | `52a5a05c1bfa5bb021bb8b44c2e0afcf8983dfa1c6c0a9d76db393e5c682ce10` | 240,000 | 119,993 (59,993 benign, 60,000 malicious) | test |
| `challenge.zip` | 32,144,161 | `dd215997b10596e4397d2b305d54afe9678e91e3051918262f0172b36e40baf1` | 6,315 | 6,315 (4,039 Win32/Win64, all malicious) | evasive set |

Every weekly file lists each sample twice (13 test samples appear more often); the copies differ only
in the capa-derived fields `caps`, `mbc` and `ttps`, which the vectorizer does not read. The
pipeline counts, samples and scores every sample once (D-126). Every line has a 0/1 label; no
unlabeled rows were dropped. Only Win32 and Win64 lines are used (the challenge set's other file
types are skipped).

### Pipeline and budget parameters

| Step | Parameters |
|---|---|
| Stage 1 (`av-train sample`) | rate 200,000 ppm (20 %), seed 2024, 4 threads; pools of 312,691 Win32 and 103,929 Win64 rows (`f32`, 10,284 B per row, 4.3 GB) |
| Stage 2 selection (`av-train train`) | 300,000 training rows, proportional over 208 strata (2 file types × 52 weeks × 2 labels): 112,508 + 112,508 Win32, 37,492 + 37,492 Win64; 50,000 disjoint validation rows; no stratum shortfall |
| Trainer | `perpetual` 2.5.0, log loss, budget 1.0, seed 2024, 4 threads, memory limit 7 GB, iteration limit 1,000, defaults otherwise (max_bin 256, missing NaN with learned direction, binary splits, `AssignToParent`) |
| Matrices | main: 300,000 × 2,568 `f64` (6.2 GB); monotone: 300,000 × 1,368 (D-127) |
| Machine | 4 cores, 15 GB RAM, Linux; wall time of the whole `train` run 23 min 49 s |

```sh
av-train sample --input data/Win32_train.zip --output data/pool_win32.bin --rate-ppm 200000 --seed 2024
av-train sample --input data/Win64_train.zip --output data/pool_win64.bin --rate-ppm 200000 --seed 2024
av-train train --pool data/pool_win32.bin --pool data/pool_win64.bin --rows 300000 \
  --validation-rows 50000 --budget 1.0 --seed 2024 --threads 4 --memory-limit-gb 7 \
  --iteration-limit 1000 --timeout-s 5400 --test data/Win32_test.zip --test data/Win64_test.zip \
  --challenge data/challenge.zip --out-dir models --prefix openav-static-v1
```

Reproducibility: training is deterministic for the same pools, parameters and thread count as
long as perpetual's memory limit, not the memory available at start, bounds its node allocation
(perpetual caps the histogram arena by the free memory it measures). In this run the monotone
model came out byte-identical to candidate D's, while the main model's trees were allowed 119
instead of 123 nodes (less free memory at start), so its file differs from D's; to reproduce a file
exactly, use a memory limit well below the free memory (an earlier 200,000-row run at 3.5 GB was
byte-identical when repeated).

### Parameter choice (validation sample, not the test set)

Candidate runs were compared on the 50,000-row validation sample only; the test archives were
evaluated in the same runs but not used for the choice. The chosen configuration D was then run
once more to produce the committed files (with the final code); all numbers below are from that
run (validation: main AUC 0.99741, TPR 96.08 % / 88.32 % / 73.31 %).

| Run | Rows | Budget | Memory limit | Iteration limit | Main: trees / size / time | Validation main AUC | Main TPR @ FPR 1 % / 0.1 % / 0.01 % | Validation monotone AUC |
|---|---|---|---|---|---|---|---|---|
| A | 200,000 | 0.5 | 3.5 GB | 300 | 93 / 237 KB / 68 s | 0.99239 | 88.94 % / 71.97 % / 34.64 % | 0.85312 |
| B | 250,000 | 0.5 | 7 GB | 300 | failed: tree 65 had a leaf value beyond ±10^6 (a numerical blow-up in the trainer; training loss stopped improving and boosting stopped), the exported file was rejected by the loader | — | — | — |
| C | 250,000 | 1.0 | 7 GB | 300 | 300 / 379 KB / 382 s | 0.99295 | 90.12 % / 75.40 % / 60.67 % | 0.86447 |
| **D** | 300,000 | 1.0 | 7 GB | 1,000 | 1,000 / 2.88 MB / 1,277 s | **0.99743** | **96.14 % / 87.78 % / 76.84 %** | 0.86029 |
| E | 300,000 | 1.5 | 7 GB | 1,000 | aborted (killed for lack of memory while a fuzz build ran next to it); not repeated within the time budget | — | — | — |

(The validation sample has 25,000 benign rows, so its 0.01 % point rests on 2 false positives.)

### Results on the test set

Win32_test + Win64_test, 479,987 distinct samples (239,987 benign, 240,000 malicious), weeks after
the training period. Thresholds are margins (`>=` flags); the probability is
`1 / (1 + exp(−margin))`.

| Model | ROC AUC (Win32 / Win64) | TPR @ FPR 1 % | TPR @ FPR 0.1 % | TPR @ FPR 0.01 % |
|---|---|---|---|---|
| main | **0.99697** (0.9970 / 0.9971) | **95.14 %** (threshold 0.6235, p 0.6510; 2,399 FP) | **84.03 %** (2.7122, p 0.9377; 239 FP) | **71.62 %** (4.3140, p 0.9868; 23 FP) |
| monotone | 0.90337 (0.9066 / 0.8955) | 43.97 % (1.6153, p 0.8341; 2,392 FP) | 22.65 % (2.7062, p 0.9374; 239 FP) | 9.33 % (3.7353, p 0.9767; 23 FP) |

For comparison, the EMBER2024 authors report ROC AUC ≈ 0.995 and ≈ 94.5 % TPR at 1 % FPR for
their LightGBM baseline (`docs/RESEARCH.md` §3).

### Challenge set (evasive malware)

Detection rate of the 4,039 Win32/Win64 challenge samples at the test-set thresholds above:

| Model | @ FPR 1 % threshold | @ FPR 0.1 % threshold | @ FPR 0.01 % threshold |
|---|---|---|---|
| main | 55.58 % | 26.39 % | 2.08 % |
| monotone | 1.96 % | 0.47 % | 0.00 % |

### Cross-check (exported model = trained model)

Both exported models were evaluated by `av_ml::eval` and by perpetual's own prediction on every
test sample and every challenge sample: 960,000 + 8,078 margins compared, **0 differ in any bit**
(D-128). The same check runs on synthetic data in every `cargo test`
(`crates/av-train/tests/cross_check.rs`).

### Model files

| File | Features | Trees | Nodes | Max depth | Bytes | SHA-256 |
|---|---|---|---|---|---|---|
| `models/openav-static-v1-main.oavm` | 2,568 | 1,000 | 115,864 | 59 | 2,785,373 | `f88fab6735efb4004fc28c8eddb551dce2dfbc471d4f00d17b404da51efaaf2b` |
| `models/openav-static-v1-monotone.oavm` | 1,368 (D-127) | 105 | 15,735 | 31 | 378,791 | `e2ffb89ee5547e2cc30e09366800d29ada516ba8c19e9e0d707e48e644b58c2b` |

Training times: main 1,235 s, monotone 106 s; streaming, vectorizing and scoring the test
archives took 48 s.

### Observations and limits

- The main model reached the iteration limit (1,000 trees); more rounds or rows would probably
  still help, at the cost of size and training time.
- The monotone model is weak on its own (AUC 0.90, 22.7 % TPR at 0.1 % FPR, almost nothing of the
  challenge set): it is meant as a padding-proof second opinion for the higher band (WP D), not
  as a detector.
- Low-FPR operating points rest on few false positives (23 at 0.01 %): the 0.01 % threshold and
  its challenge rate move noticeably between runs (2.08 % here, 6.76 % for candidate D); WP D
  chooses the thresholds and checks them against System32.
- The challenge set shows the expected weakness of static models against evasive samples.

## Engine integration (Phase 7 WP D)

### Thresholds (D-131)

`av-train calibrate` evaluates both committed model files with `av_ml::eval` alone on every
de-duplicated Win32/Win64 test sample (the same 479,987 samples as above: 239,987 benign,
240,000 malicious; 960,000 lines read) and on the 4,039 Win32/Win64 challenge samples (35 s,
4 threads). Thresholds are margins (`>=` flags), chosen with the same rule as the training report
(the smallest margin that flags at most `floor(target · benign)` benign samples); they equal the
training report's values bit for bit and are pinned in `av_scan::ml`.

```sh
av-train calibrate --test data/Win32_test.zip --test data/Win64_test.zip \
  --challenge data/challenge.zip            # defaults: models/, targets 1e-4 / 1e-2 / 1e-3
```

| Signal | Rule (margins) | Test FP (FPR) | Test TPR (Win32 / Win64) | Challenge |
|---|---|---|---|---|
| `ML-MALWARE-HIGH` | main ≥ 4.314005376244496 (main at FPR 0.01 %) **and** monotone ≥ 1.615305474449997 (monotone at FPR 1 %) | 6 (0.0025 %; Win32 6, Win64 0) | 41.45 % (42.34 % / 38.80 %) | 0.10 % |
| `ML-MALWARE-MEDIUM` | otherwise main ≥ 2.7122493307369955 (main at FPR 0.1 %) | 233 (0.097 %) | 42.57 % | 26.29 % |
| either band | | 239 (0.0996 %) | 84.03 % (82.35 % / 89.05 %) | 26.39 % |

Monotone agreement for the high band, main threshold fixed at its 0.01 % point (test split):

| Monotone target FPR | Monotone threshold | HIGH FP | HIGH TPR | HIGH challenge |
|---|---|---|---|---|
| none | — | 23 | 71.62 % | 2.08 % |
| 10 % | 0.2732 | 19 | 59.56 % | 1.91 % |
| 5 % | 0.9402 | 15 | 51.85 % | 0.45 % |
| **1 % (chosen)** | **1.6153** | **6** | **41.45 %** | **0.10 %** |
| 0.1 % | 2.7062 | 3 | 22.18 % | 0.02 % |

Margin quantiles on the test split (nearest rank):

| Model / class | p50 | p90 | p99 | p99.9 | p99.99 | max |
|---|---|---|---|---|---|---|
| main / benign | −6.591 | −2.425 | 0.623 | 2.712 | 4.314 | 7.365 |
| main / malicious | 6.220 | 10.723 | 12.706 | 13.792 | 14.591 | 16.011 |
| monotone / benign | −1.383 | 0.273 | 1.615 | 2.706 | 3.735 | 4.535 |
| monotone / malicious | 1.157 | 3.490 | 4.735 | 5.503 | 6.043 | 7.916 |

The thresholds are chosen on the test split itself (the 25,000 benign rows of the validation
sample are too few for a 0.01 % point, which would rest on 2 false positives), so the test FPRs
above hold by construction; out-of-sample checks are the benign corpus below and the System32
run.

### Scores and policy (D-132)

Source `Ml` (policy cap 60, never decisive), direction `Suspicious`, one signal per object:
`ML-MALWARE-HIGH` 40 points (the `Suspicious` threshold: alone it makes an object `Suspicious`;
a valid Microsoft signature, −30, brings it back to `Clean`), `ML-MALWARE-MEDIUM` 15 points
(never `Suspicious` alone, nor next to an invalid signature, +20, or high-entropy code, +15;
`Suspicious` together with an indicator of 25 points or more, e.g. a packer section or a name
trick). ML alone can never reach `Malicious` (100).

### Benign PE sanity run (Linux)

All Windows PEs available on the development machine that are not test fixtures of this
repository, scanned with `av-cli scan` (release build, the committed models) and, as the
calibration test would print them, with `fp_corpus_calibration` (`AV_FP_CORPUS` pointing at the
corpus): 44 files from installed tools (Python launchers of distlib/installer/setuptools, the
Rust standard library DLL for `x86_64-pc-windows-msvc`, ripgrep, jansi, small Node.js helper
tools, libmwemu's test fixtures; 30 distinct) and 8 Go programs cross-compiled for this run from
the Go toolchain's own sources (`gofmt`, `go`, `vet`, `doc` for windows/386 and windows/amd64);
none executed, none committed.

| | Value |
|---|---|
| PE objects scored | 52 (38 distinct), all unsigned |
| main margin | p50 −0.698, p90 2.206, max 4.654 |
| monotone margin | p50 −1.273, p90 −0.659, max 0.305 |
| main ≥ medium threshold | 5 objects, all distinct (`fastlist` x86 and x64, a 12.8 KB libmwemu test loader, `gofmt` and `doc` for amd64) |
| main ≥ high threshold | 1 (the 12.8 KB test loader, 4.654) |
| monotone ≥ high threshold | 0 |
| band HIGH / MEDIUM | 0 / 5 — every file stayed `Clean` (MEDIUM alone is 15 points) |

The medium band is reached by benign but unusual programs far more often than the test split's
0.1 % (5 of 38 distinct files here); this is why MEDIUM is a corroborating vote only. No benign
file came near the monotone threshold (max 0.305 vs 1.615), which is what keeps HIGH quiet.

### Model size and latency (D-133)

The models add 3,164,164 bytes to `av-scan` (`include_bytes!`: main 2,785,373 B with 1,000 trees
and 115,864 nodes, monotone 378,791 B with 105 trees and 15,735 nodes); loaded once per process
in 4.8 ms (release build, both models, with full validation); in memory about 3.2 MB of nodes.

Per-file latency of the stage (`cargo run -p av-scan --release --example ml_latency -- --repeat 5
<corpus>`; release profile, no `target-cpu`/`RUSTFLAGS`, i.e. the x86-64-v1 baseline; Linux, one
thread, Intel Xeon @ 2.30 GHz cloud VM with 4 vCPUs; median of 5 runs per file; the 52 PE files of
the corpus above, 3.9 KB to 19.8 MB, median 102 KB):

| | Extraction | Vectorization | Evaluation (both models) | Total |
|---|---|---|---|---|
| median file | 0.80 ms | 0.016 ms | 0.026 ms | **0.85 ms** |
| p95 | | | | **90.2 ms** (vet, 10.6 MB) |
| max | 160.0 ms | 0.070 ms | 0.146 ms | **160.2 ms** (go, 19.2 MB) |

Feature extraction is 95 % of the time and grows linearly with the file size (≈ 8 ms per MB:
byte histograms, byte-entropy windows and the string regexes run over the whole file);
evaluation of the 1,105 trees takes 20–150 µs. Against the whole scan of the same files
(`av-cli scan`, all stages): median scan 27 ms per file vs 0.85 ms for ML; summed over the
corpus about 0.74 s of 13.6 s (≈ 5 %); for the largest files 152 ms of a 1.8 s scan (go) and 90 ms
of 2.7 s (vet). The stage does not dominate scan time.

### System32 calibration

Windows CI run 38 (GitHub `windows-latest` runner, 2026-11-30), D-45 calibration step with the
models on (blocking): 21,524 objects scanned, **0 Malicious, 0 Suspicious** (21,521 clean,
3 incomplete, 34 errors, 5 skipped — the same non-ML categories as before WP D).

| Quantity | Value |
|---|---|
| Native PE objects scored | 8,631 (143 .NET images not applicable, 1 prefix/duplicate) |
| Main margin | p50 −8.2643, p90 −4.9600, p99 −1.8728, p99.9 −0.3262, **max 1.5383** (MEDIUM threshold 2.7122, HIGH 4.3140) |
| Monotone margin | p50 −0.2691, p90 1.0412, p99 1.8217, p99.9 2.5437, max 3.5158 (HIGH agreement threshold 1.6153; 160 objects at or above it) |
| Objects in a band | **HIGH 0, MEDIUM 0** |

The highest main margins were `docker-credential-wincred.exe` (1.5383, unsigned, monotone
−0.6764), `wextract.exe` (1.4206), `bnadi.sys` (1.2555), `mcupdate_GenuineIntel.dll` (0.5935),
`iexpress.exe` (0.4373) and `sftp-server.exe` (0.3505); all Microsoft-signed except the docker
helper, all `Clean` with score 0. The closest System32 object stays 1.17 margin units (a factor of
about 3.2 in odds) below the MEDIUM threshold. The monotone model alone would have agreed for 160
objects, which confirms that it is a guard on HIGH and not a detector by itself (D-131). The
second calibration pass with the clean-hash list (8,755 top-level PE/MZ objects) also stayed
0/0.

