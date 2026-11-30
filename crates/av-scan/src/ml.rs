// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The static ML vote (Phase 7 WP D, D-130..D-132): the two committed models, their calibrated
//! margin thresholds and the `Ml` signals.
//!
//! **Models** (D-130). `models/openav-static-v1-main.oavm` (2,568 features, 1,000 trees) and
//! `models/openav-static-v1-monotone.oavm` (1,368 add-only features, D-127) are compiled into
//! this crate (`include_bytes!`, like the capa-rules bundle) and loaded once per process by
//! [`MlModels::bundled`] with the hostile-input loader [`av_ml::model::Model::load`]. A model
//! that does not load is an error of [`MlModels::bundled`] — the embedder's engine construction
//! fails (`av-cli`), the stage is never silently off. The thresholds below belong to exactly
//! these bytes (their SHA-256 values are pinned by tests); [`MlModels::fingerprint`] covers both
//! models, the thresholds and the scores and goes into the engine's definitions fingerprint.
//!
//! **Features.** [`av_ml::features::extract`] + `vectorize` (the single EMBER2024 v3 extractor
//! shared with training, H-17), bounded by the scan [`Budget`] (file-size cap and deadline).
//!
//! **Thresholds** (D-131) are margins, not probabilities (the probability uses the host's `exp`,
//! the margin is bit-exact on every host, D-124), chosen by `av-train calibrate` on the
//! EMBER2024 test split (479,987 distinct Win32/Win64 samples, 239,987 benign) with "the
//! smallest margin that flags at most `floor(target · benign)` benign samples":
//!
//! | Band | Rule | Test FP / FPR | Test TPR |
//! |---|---|---|---|
//! | [`ML_MALWARE_HIGH_ID`] | main ≥ [`HIGH_MAIN_THRESHOLD`] (main at FPR 0.01 %) **and** monotone ≥ [`HIGH_MONOTONE_THRESHOLD`] (monotone at FPR 1 %) | 6 / 0.0025 % | 41.45 % |
//! | [`ML_MALWARE_MEDIUM_ID`] | otherwise main ≥ [`MEDIUM_MAIN_THRESHOLD`] (main at FPR 0.1 %) | 233 / 0.097 % | 42.57 % |
//!
//! **Scores** (D-132): source `Ml` (policy cap 60, never decisive), direction `Suspicious`.
//! HIGH = [`HIGH_SCORE`] (40, the `Suspicious` threshold) reaches `Suspicious` alone, unless a
//! valid Microsoft signature (−30) or another benign signal lowers it; MEDIUM =
//! [`MEDIUM_SCORE`] (15) is a corroborating vote only: it needs an indicator of 25 points or
//! more from another source (and stays below `Suspicious` next to an invalid signature, +20, or
//! high-entropy code, +15), because benign but unusual programs (small launchers, Go binaries)
//! reach the medium band far more often than the test split's 0.1 % (`docs/ML_REPORT.md`). ML
//! alone can never reach `Malicious` (40 < 60 cap < 100). One object gets at most one of the two
//! signals.
//!
//! **Scope.** Whole native PE objects only ([`crate::filetype::FileType::Pe`]; not a prefix of a
//! larger file): top-level files, archive members, carved objects, `<trimmed>` contents and
//! `<emu-dump:0x…>` children that are PEs. .NET images are out of scope: EMBER2024 files them
//! under a separate file type that was not trained on (D-126), so the models have never seen
//! one. A DOS `MZ` object without a PE header is not scored either (no PE features).

use std::sync::{Arc, OnceLock};

use av_core::{Budget, Signal, SignalSource};
use av_ml::features::{self, FeatureError};
use av_ml::model::{Model, ModelError};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The committed main model (D-128).
pub static MAIN_MODEL: &[u8] = include_bytes!("../../../models/openav-static-v1-main.oavm");
/// The committed monotone model (D-127, D-128).
pub static MONOTONE_MODEL: &[u8] = include_bytes!("../../../models/openav-static-v1-monotone.oavm");

/// ID of the high band.
pub const ML_MALWARE_HIGH_ID: &str = "ML-MALWARE-HIGH";
/// ID of the medium band.
pub const ML_MALWARE_MEDIUM_ID: &str = "ML-MALWARE-MEDIUM";

/// Main-model margin of the high band: the test-split threshold at FPR 0.01 % (23 of 239,987
/// benign samples at or above it).
pub const HIGH_MAIN_THRESHOLD: f64 = 4.314_005_376_244_496;
/// Monotone-model margin the high band also needs: the test-split threshold at FPR 1 % (2,392
/// benign samples at or above it).
pub const HIGH_MONOTONE_THRESHOLD: f64 = 1.615_305_474_449_997;
/// Main-model margin of the medium band: the test-split threshold at FPR 0.1 % (239 benign
/// samples at or above it).
pub const MEDIUM_MAIN_THRESHOLD: f64 = 2.712_249_330_736_995_5;

/// Points of [`ML_MALWARE_HIGH_ID`]: exactly the `Suspicious` threshold (40), never `Malicious`.
pub const HIGH_SCORE: u16 = 40;
/// Points of [`ML_MALWARE_MEDIUM_ID`]: below `Suspicious` alone; corroborates an indicator of at
/// least 25 points from another source.
pub const MEDIUM_SCORE: u16 = 15;
/// Confidence of [`ML_MALWARE_HIGH_ID`] (informational: `Ml` is never decisive).
pub const HIGH_CONFIDENCE: u8 = 80;
/// Confidence of [`ML_MALWARE_MEDIUM_ID`].
pub const MEDIUM_CONFIDENCE: u8 = 60;

/// The margin thresholds of the two bands (`>=` flags).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Thresholds {
    /// Main model, high band.
    pub high_main: f64,
    /// Monotone model, high band (agreement).
    pub high_monotone: f64,
    /// Main model, medium band.
    pub medium_main: f64,
}

/// The calibrated thresholds of the committed models (D-131).
pub const BUNDLED_THRESHOLDS: Thresholds = Thresholds {
    high_main: HIGH_MAIN_THRESHOLD,
    high_monotone: HIGH_MONOTONE_THRESHOLD,
    medium_main: MEDIUM_MAIN_THRESHOLD,
};

/// The band of a scored object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MlBand {
    /// [`ML_MALWARE_HIGH_ID`].
    High,
    /// [`ML_MALWARE_MEDIUM_ID`].
    Medium,
}

/// The band of the margins `main` / `monotone` under `t`: HIGH needs both models, MEDIUM the
/// main model alone. NaN never flags (the loader keeps margins finite anyway).
#[must_use]
pub fn classify(main: f64, monotone: f64, t: &Thresholds) -> Option<MlBand> {
    if main >= t.high_main && monotone >= t.high_monotone {
        Some(MlBand::High)
    } else if main >= t.medium_main {
        Some(MlBand::Medium)
    } else {
        None
    }
}

/// The ML result of one object ([`crate::engine::ObjectReport::ml`]).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct MlScore {
    /// Margin of the main model (log-odds; higher = more malicious).
    pub main_margin: f64,
    /// Margin of the monotone model.
    pub monotone_margin: f64,
    /// The band, when one applies (absent from the JSON otherwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band: Option<MlBand>,
}

impl MlScore {
    /// The signal of the band, if any.
    #[must_use]
    pub fn signal(&self, t: &Thresholds) -> Option<Signal> {
        let band = self.band?;
        let (confidence, score, id, rule) = match band {
            MlBand::High => (
                HIGH_CONFIDENCE,
                HIGH_SCORE,
                ML_MALWARE_HIGH_ID,
                format!(
                    "main margin {:.4} >= {:.4} and monotone margin {:.4} >= {:.4}",
                    self.main_margin, t.high_main, self.monotone_margin, t.high_monotone
                ),
            ),
            MlBand::Medium => (
                MEDIUM_CONFIDENCE,
                MEDIUM_SCORE,
                ML_MALWARE_MEDIUM_ID,
                format!(
                    "main margin {:.4} >= {:.4} (monotone margin {:.4})",
                    self.main_margin, t.medium_main, self.monotone_margin
                ),
            ),
        };
        Some(Signal::suspicious(
            SignalSource::Ml,
            confidence,
            score,
            id,
            format!("static ML model rates the file as malware-like: {rule}"),
        ))
    }
}

/// Why the models could not be loaded.
#[derive(Debug, Clone, PartialEq)]
pub enum MlError {
    /// The main model file was rejected by the loader.
    Main(ModelError),
    /// The monotone model file was rejected by the loader.
    Monotone(ModelError),
    /// A threshold is not a finite number.
    Thresholds,
}

impl std::fmt::Display for MlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Main(e) => write!(f, "ML main model: {e}"),
            Self::Monotone(e) => write!(f, "ML monotone model: {e}"),
            Self::Thresholds => f.write_str("ML thresholds must be finite"),
        }
    }
}

impl std::error::Error for MlError {}

struct Inner {
    main: Model,
    monotone: Model,
    thresholds: Thresholds,
}

/// The loaded models with their thresholds (cheap to clone; compared by
/// [`MlModels::fingerprint`]).
#[derive(Clone)]
pub struct MlModels {
    inner: Arc<Inner>,
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for MlModels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlModels")
            .field("main", &crate::hashdb::to_hex(&self.inner.main.sha256()))
            .field(
                "monotone",
                &crate::hashdb::to_hex(&self.inner.monotone.sha256()),
            )
            .field("thresholds", &self.inner.thresholds)
            .field("fingerprint", &crate::hashdb::to_hex(&self.fingerprint))
            .finish()
    }
}

impl PartialEq for MlModels {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

impl Eq for MlModels {}

impl MlModels {
    /// The committed models ([`MAIN_MODEL`], [`MONOTONE_MODEL`]) with [`BUNDLED_THRESHOLDS`],
    /// loaded once per process.
    ///
    /// # Errors
    /// A model file the loader rejects (never expected for the committed files; tested).
    pub fn bundled() -> Result<Self, MlError> {
        static BUNDLED: OnceLock<Result<MlModels, MlError>> = OnceLock::new();
        BUNDLED
            .get_or_init(|| Self::from_bytes(MAIN_MODEL, MONOTONE_MODEL, BUNDLED_THRESHOLDS))
            .clone()
    }

    /// Loads two model files with their thresholds (both models take the full 2,568-dimensional
    /// vector; the loader checks the feature version and count).
    ///
    /// # Errors
    /// A model file the loader rejects, a threshold that is not finite.
    pub fn from_bytes(
        main: &[u8],
        monotone: &[u8],
        thresholds: Thresholds,
    ) -> Result<Self, MlError> {
        if ![
            thresholds.high_main,
            thresholds.high_monotone,
            thresholds.medium_main,
        ]
        .iter()
        .all(|t| t.is_finite())
        {
            return Err(MlError::Thresholds);
        }
        let main = Model::load(main).map_err(MlError::Main)?;
        let monotone = Model::load(monotone).map_err(MlError::Monotone)?;
        let mut h = Sha256::new();
        h.update(b"av-scan ml v1");
        h.update(main.sha256());
        h.update(monotone.sha256());
        for t in [
            thresholds.high_main,
            thresholds.high_monotone,
            thresholds.medium_main,
        ] {
            h.update(t.to_bits().to_le_bytes());
        }
        for (score, confidence) in [
            (HIGH_SCORE, HIGH_CONFIDENCE),
            (MEDIUM_SCORE, MEDIUM_CONFIDENCE),
        ] {
            h.update(score.to_le_bytes());
            h.update([confidence]);
        }
        Ok(Self {
            fingerprint: h.finalize().into(),
            inner: Arc::new(Inner {
                main,
                monotone,
                thresholds,
            }),
        })
    }

    /// Identity of both models, the thresholds and the scores (for the engine's definitions
    /// fingerprint).
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The main model.
    #[must_use]
    pub fn main(&self) -> &Model {
        &self.inner.main
    }

    /// The monotone model.
    #[must_use]
    pub fn monotone(&self) -> &Model {
        &self.inner.monotone
    }

    /// The thresholds.
    #[must_use]
    pub fn thresholds(&self) -> &Thresholds {
        &self.inner.thresholds
    }

    /// Extracts the features of `data` under `budget` and scores them with both models.
    ///
    /// # Errors
    /// The extractor's error (file-size cap, deadline, empty input, internal), or an evaluation
    /// invariant failure (reported as [`FeatureError::Internal`]; never expected).
    pub fn score(&self, data: &[u8], budget: &Budget) -> Result<MlScore, FeatureError> {
        let vector = features::feature_vector(data, budget)?;
        let main_margin = self
            .inner
            .main
            .margin(&vector)
            .map_err(|_| FeatureError::Internal("main model evaluation failed"))?;
        let monotone_margin = self
            .inner
            .monotone
            .margin(&vector)
            .map_err(|_| FeatureError::Internal("monotone model evaluation failed"))?;
        Ok(MlScore {
            main_margin,
            monotone_margin,
            band: classify(main_margin, monotone_margin, &self.inner.thresholds),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::float_cmp)]
mod tests {
    use super::*;

    /// The calibrated values (D-131) and the exact model files they belong to.
    #[test]
    fn thresholds_and_scores_are_pinned() {
        assert_eq!(
            HIGH_MAIN_THRESHOLD.to_bits(),
            4.314_005_376_244_496f64.to_bits()
        );
        assert_eq!(
            HIGH_MONOTONE_THRESHOLD.to_bits(),
            1.615_305_474_449_997f64.to_bits()
        );
        assert_eq!(
            MEDIUM_MAIN_THRESHOLD.to_bits(),
            2.712_249_330_736_995_5f64.to_bits()
        );
        const { assert!(MEDIUM_MAIN_THRESHOLD < HIGH_MAIN_THRESHOLD) };
        let m = MlModels::bundled().unwrap();
        assert_eq!(
            crate::hashdb::to_hex(&m.main().sha256()),
            "f88fab6735efb4004fc28c8eddb551dce2dfbc471d4f00d17b404da51efaaf2b"
        );
        assert_eq!(
            crate::hashdb::to_hex(&m.monotone().sha256()),
            "e2ffb89ee5547e2cc30e09366800d29ada516ba8c19e9e0d707e48e644b58c2b"
        );
        assert_eq!(m.main().tree_count(), 1_000);
        assert_eq!(m.monotone().tree_count(), 105);
        assert_eq!(*m.thresholds(), BUNDLED_THRESHOLDS);
        assert_eq!((HIGH_SCORE, MEDIUM_SCORE), (40, 15));
    }

    /// The policy intent (D-132): ML alone reaches `Suspicious` only through HIGH, never
    /// `Malicious`; a Microsoft signature keeps even HIGH below `Suspicious`; MEDIUM needs
    /// corroboration.
    #[test]
    fn scores_follow_the_policy_intent() {
        use av_core::{Policy, Verdict, decide};
        let policy = Policy::default();
        let cap = policy
            .source_caps
            .iter()
            .find(|(s, _)| *s == SignalSource::Ml)
            .map(|(_, c)| *c)
            .unwrap();
        assert_eq!(cap, 60);
        assert!(cap < policy.malicious_threshold);
        assert!(!policy.decisive_sources.contains(&SignalSource::Ml));
        let t = BUNDLED_THRESHOLDS;
        let high = MlScore {
            main_margin: 9.0,
            monotone_margin: 3.0,
            band: Some(MlBand::High),
        }
        .signal(&t)
        .unwrap();
        let medium = MlScore {
            main_margin: 3.0,
            monotone_margin: -1.0,
            band: Some(MlBand::Medium),
        }
        .signal(&t)
        .unwrap();
        assert_eq!((high.id.as_str(), high.score), (ML_MALWARE_HIGH_ID, 40));
        assert_eq!(
            (medium.id.as_str(), medium.score),
            (ML_MALWARE_MEDIUM_ID, 15)
        );
        assert_eq!(high.source, SignalSource::Ml);
        assert_eq!(
            decide(std::slice::from_ref(&high), &policy).verdict,
            Verdict::Suspicious
        );
        assert_eq!(
            decide(std::slice::from_ref(&medium), &policy).verdict,
            Verdict::Clean
        );
        // Both IDs together (never emitted by the engine) still stay below Malicious.
        let both = decide(&[high.clone(), medium.clone()], &policy);
        assert_eq!((both.score, both.verdict), (55, Verdict::Suspicious));
        assert!(both.score <= cap);
        let microsoft = Signal::benign(SignalSource::Signature, 90, 30, "SIG-VALID-MICROSOFT", "t");
        assert_eq!(
            decide(&[high.clone(), microsoft], &policy).verdict,
            Verdict::Clean
        );
        // MEDIUM corroborates an indicator of 25 points (a packer section) ...
        let packer = Signal::suspicious(SignalSource::Pe, 60, 25, "PE-PACKER-SECTION", "t");
        assert_eq!(
            decide(&[medium.clone(), packer], &policy).verdict,
            Verdict::Suspicious
        );
        // ... but not an invalid signature (+20) or high-entropy code (+15) alone.
        let invalid = Signal::suspicious(SignalSource::Signature, 60, 20, "SIG-INVALID", "t");
        let entropy = Signal::suspicious(SignalSource::Pe, 60, 15, "PE-HIGH-ENTROPY-CODE", "t");
        assert_eq!(
            decide(&[medium.clone(), invalid], &policy).verdict,
            Verdict::Clean
        );
        assert_eq!(decide(&[medium, entropy], &policy).verdict, Verdict::Clean);
        assert!(
            MlScore {
                main_margin: 0.0,
                monotone_margin: 0.0,
                band: None
            }
            .signal(&t)
            .is_none()
        );
    }

    #[test]
    fn bands_at_the_thresholds() {
        let t = BUNDLED_THRESHOLDS;
        let below = |x: f64| x.next_down();
        assert_eq!(
            classify(HIGH_MAIN_THRESHOLD, HIGH_MONOTONE_THRESHOLD, &t),
            Some(MlBand::High)
        );
        assert_eq!(
            classify(HIGH_MAIN_THRESHOLD, below(HIGH_MONOTONE_THRESHOLD), &t),
            Some(MlBand::Medium),
            "the monotone model must agree for HIGH"
        );
        assert_eq!(
            classify(below(HIGH_MAIN_THRESHOLD), 100.0, &t),
            Some(MlBand::Medium)
        );
        assert_eq!(
            classify(MEDIUM_MAIN_THRESHOLD, -100.0, &t),
            Some(MlBand::Medium)
        );
        assert_eq!(classify(below(MEDIUM_MAIN_THRESHOLD), 100.0, &t), None);
        assert_eq!(classify(f64::NAN, f64::NAN, &t), None);
    }

    #[test]
    fn fingerprint_covers_models_and_thresholds() {
        let a = MlModels::bundled().unwrap();
        assert_eq!(a, MlModels::bundled().unwrap());
        let other = Thresholds {
            medium_main: 3.0,
            ..BUNDLED_THRESHOLDS
        };
        let b = MlModels::from_bytes(MAIN_MODEL, MONOTONE_MODEL, other).unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
        // The monotone model in the main slot: another model, another fingerprint.
        let c = MlModels::from_bytes(MONOTONE_MODEL, MONOTONE_MODEL, BUNDLED_THRESHOLDS).unwrap();
        assert_ne!(a.fingerprint(), c.fingerprint());
        assert!(matches!(
            MlModels::from_bytes(b"not a model", MONOTONE_MODEL, BUNDLED_THRESHOLDS),
            Err(MlError::Main(_))
        ));
        assert!(matches!(
            MlModels::from_bytes(MAIN_MODEL, &MONOTONE_MODEL[..100], BUNDLED_THRESHOLDS),
            Err(MlError::Monotone(_))
        ));
        let nan = Thresholds {
            high_main: f64::NAN,
            ..BUNDLED_THRESHOLDS
        };
        assert_eq!(
            MlModels::from_bytes(MAIN_MODEL, MONOTONE_MODEL, nan).unwrap_err(),
            MlError::Thresholds
        );
        assert!(format!("{a:?}").contains("f88fab67"));
    }

    #[test]
    fn score_respects_the_budget() {
        use av_core::{LimitHit, ScanLimits};
        let m = MlModels::bundled().unwrap();
        let pe = av_testkit::pe(&[]);
        let ok = m.score(&pe, &Budget::new(ScanLimits::default())).unwrap();
        assert!(ok.main_margin.is_finite() && ok.monotone_margin.is_finite());
        assert_eq!(
            ok.band,
            classify(ok.main_margin, ok.monotone_margin, &BUNDLED_THRESHOLDS)
        );
        let small = ScanLimits {
            max_file_size: 16,
            ..ScanLimits::default()
        };
        assert_eq!(
            m.score(&pe, &Budget::new(small)),
            Err(FeatureError::Limit(LimitHit::FileSize))
        );
        let expired = ScanLimits {
            max_duration: std::time::Duration::ZERO,
            ..ScanLimits::default()
        };
        let budget = Budget::new(expired);
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!(
            m.score(&pe, &budget),
            Err(FeatureError::Limit(LimitHit::Deadline))
        );
    }
}
