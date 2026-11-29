# Phase 7 Plan — Static ML

> Acceptance (`docs/PROJECT_BRIEF.md` §8): **reported AUC, false-positive rate and latency** for a
> trained static model, with calibrated thresholds. The brief's original stack (Python LightGBM →
> ONNX → `ort`) is replaced by decisions D-13 and the research in `docs/RESEARCH.md` §1/§3/§4: a pure
> Rust training pipeline and an own tree evaluator. ML is **one vote** (`SignalSource::Ml`, never
> decisive) and stays below Malicious on its own.

## 1. Scope

| In | Out (later) |
|---|---|
| `av-ml::features`: the **single** EMBER2024 v3 feature extractor (2,568 dimensions) shared by training and scanning (H-17), bounded, fuzzed | Feature vector v2 with emulation-unpacked "inner" image (H-15 v2, after Phase 6.5 data exists) |
| `av-train` (bin): reads EMBER2024 JSONL feature files line by line, trains gradient-boosted trees with `perpetual` (pure Rust, primary) and cross-checks with `forust-ml`; a **monotone second model** (features where "more" can only mean "more malicious", Incer et al.) against padding | Behaviour-feature model (P-VK-5, after Phase 11) |
| Model file format: flat arrays (nodes, thresholds, leaf values), versioned header, SHA-256, size caps, Ed25519 signature slot (Phase 9 update channel) | Online learning, cloud models |
| `av-ml::eval`: own flat-array tree evaluator (no `ort`, no ONNX — D-13), bounded depth/nodes, deterministic | GPU anything |
| Engine stage `Ml` (cost-ordered, skippable by the H-1 gate for allow-listed objects), signals `ML-MALWARE-HIGH` / `ML-MALWARE-MEDIUM` with calibrated thresholds, both source `Ml`, capped below Malicious alone; the monotone model must agree for the higher band | |
| Evaluation report: ROC AUC, TPR at 1e-3 and 1e-2 FPR, challenge-set results (EMBER2024's 6,315 evasive samples), per-file latency, model size, System32 false positives | |

## 2. Design rules

- **Parity:** the extractor reproduces EMBER2024 v3 exactly (sklearn `FeatureHasher` = MurmurHash3
  x86_32 seed 0 with its signed/unsigned groups, float32 byte-entropy arithmetic, upstream string
  regexes copied as they are, pefile's tolerance vs goblin's strictness handled explicitly). A
  golden-file parity test against EMBER reference vectors fails CI on drift (H-17).
- **Data never enters the repository** (`/data` is git-ignored): EMBER2024 (Apache-2.0,
  Hugging Face `joyce8/EMBER2024`) is downloaded in the cloud build environment; only the trained
  model file (our own artefact) and the evaluation report are committed.
- **Memory:** streaming JSONL reader, u8 binning; training runs in the cloud build environment, not
  on target machines; inference fits the low-memory target (model ≤ a few MB, evaluation
  microseconds per file).
- **Calibration:** thresholds chosen on a held-out temporal split (EMBER's weekly split) for a target
  false-positive rate; the System32 calibration (D-45) must stay 0 Malicious / 0 Suspicious with the
  model enabled.
- **Untrusted input:** the extractor parses hostile PEs → bounded, `clippy::indexing_slicing` clean,
  fuzz target `ml_features`; the model loader → fuzz target `ml_model_load`.

## 3. Work packages

| WP | What | Crate |
|---|---|---|
| A | Feature extractor + parity tests against EMBER reference vectors | `av-ml::features` |
| B | Training pipeline (`perpetual`, `forust-ml` cross-check, monotone model), model export | `av-train` |
| C | Model format + own evaluator + loader | `av-ml::model`, `av-ml::eval` |
| D | Engine stage `Ml`, signals, calibration, report (AUC/FPR/latency), System32 run | `av-scan`, `av-cli`, CI |

## 4. Threat-model questions (to be written into THREAT_MODEL.md)

Evasion: adversarial padding/section injection (monotone model, ML is one vote), packed files (ML
sees the shell until Phase 6.5 data feeds v2), feature-space attacks on hashing collisions.
Weaponization: crafted PEs against the extractor (bounds, fuzzing, worker), poisoned training data
(only EMBER/curated sources, recorded hashes), swapped model files (hash now, signature in Phase 9).
Failure: false positives on unusual but legitimate software (calibration, Suspicious band only),
distribution shift over time (temporal evaluation, model versioning). Blind spots: non-PE files
(scripts, documents) are not covered by this model; brand-new families until retraining.

## 5. Acceptance

- Evaluation report committed (`docs/ML_REPORT.md`): ROC AUC, TPR at fixed FPRs, challenge-set
  numbers, per-file latency on the x86-64-v1 baseline, model size, with the exact data/version used.
- Parity test, evaluator unit tests, fuzz targets, System32 calibration 0/0 with the model on.
- Per D-95 the independent audit covering Phases 6.5, 7 and 8 runs after Phase 8.
