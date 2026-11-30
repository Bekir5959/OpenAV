// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The flat-array tree evaluator (Phase 7 WP C, D-124, D-13: no ONNX, no `ort`).
//!
//! Dependency-free and iterative: each tree is walked from its root with a loop bounded by
//! [`crate::model::MAX_DEPTH`] steps; children always point forward (checked by the loader), so a
//! walk can neither cycle nor leave its tree.
//!
//! # Split semantics (identical to the trainer, `perpetual` 2.5.0 `Node::get_child_idx` with
//! missing value NaN)
//!
//! * The feature value (`f32`, as produced by [`crate::features::vectorize`]) is widened to `f64`
//!   exactly; thresholds are stored as `f64`.
//! * NaN goes to the node's `missing` child (which may be the left or right child or a third,
//!   dedicated branch).
//! * Otherwise `x < threshold` goes left and `x >= threshold` goes right (strict `<`); infinities
//!   compare normally.
//! * The margin is `base_score` plus the leaf values, added in `f64` in tree order (the trainer
//!   adds each tree's `f32` leaf value widened to `f64` the same way), so margins are bit-exact.
//! * Probability (binary logistic) = `1 / (1 + exp(−margin))`. `exp` comes from the platform's
//!   math library, so the probability may differ in the last bit between hosts; decisions should
//!   compare margins (thresholds can be stored as margins) when bit-exactness matters.

use crate::model::{LEAF, MAX_DEPTH, Model, Objective};

/// The result of evaluating a model on one feature vector.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Prediction {
    /// Raw margin (log-odds for the logistic objective). Always finite.
    pub margin: f64,
    /// Probability of the positive (malicious) class, in `[0, 1]`.
    pub probability: f64,
}

/// Why a vector could not be evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalError {
    /// The vector does not have the model's feature count.
    FeatureCount {
        /// What the model expects.
        expected: usize,
        /// What was passed.
        got: usize,
    },
    /// A loaded model violated an invariant the loader guarantees (never expected).
    Internal(&'static str),
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FeatureCount { expected, got } => {
                write!(
                    f,
                    "feature vector has {got} values, the model expects {expected}"
                )
            }
            Self::Internal(what) => write!(f, "model evaluation invariant failed: {what}"),
        }
    }
}

impl std::error::Error for EvalError {}

/// The logistic link: `1 / (1 + exp(−margin))`.
pub fn sigmoid(margin: f64) -> f64 {
    1.0 / (1.0 + (-margin).exp())
}

impl Model {
    /// The raw margin of `features`.
    ///
    /// # Errors
    /// [`EvalError::FeatureCount`] when `features.len()` is not the model's feature count.
    pub fn margin(&self, features: &[f32]) -> Result<f64, EvalError> {
        if features.len() != self.feature_count() {
            return Err(EvalError::FeatureCount {
                expected: self.feature_count(),
                got: features.len(),
            });
        }
        let mut margin = self.base_score;
        for &root in &self.roots {
            let mut idx = root as usize;
            let mut done = false;
            for _ in 0..=MAX_DEPTH {
                let node = self
                    .nodes
                    .get(idx)
                    .ok_or(EvalError::Internal("node index out of range"))?;
                if node.feature == LEAF {
                    margin += node.value;
                    done = true;
                    break;
                }
                let x = features
                    .get(node.feature as usize)
                    .copied()
                    .ok_or(EvalError::Internal("feature index out of range"))?;
                idx = if x.is_nan() {
                    node.missing
                } else if f64::from(x) < node.value {
                    node.left
                } else {
                    node.right
                } as usize;
            }
            if !done {
                return Err(EvalError::Internal("tree walk exceeded the depth limit"));
            }
        }
        Ok(margin)
    }

    /// Margin and probability of `features`.
    ///
    /// # Errors
    /// As [`Model::margin`].
    pub fn predict(&self, features: &[f32]) -> Result<Prediction, EvalError> {
        let margin = self.margin(features)?;
        let probability = match self.objective {
            Objective::BinaryLogistic => sigmoid(margin),
        };
        Ok(Prediction {
            margin,
            probability,
        })
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::arithmetic_side_effects)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::features::DIM;
    use crate::model::{ModelParts, Node};

    fn meta() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("training_data".to_owned(), "unit test".to_owned()),
            ("training_run".to_owned(), "hand-built".to_owned()),
        ])
    }

    fn model(base_score: f64, trees: Vec<Vec<Node>>) -> Model {
        ModelParts {
            base_score,
            trees,
            metadata: meta(),
        }
        .encode()
        .unwrap()
        .1
    }

    fn vec_with(pairs: &[(usize, f32)]) -> Vec<f32> {
        let mut v = vec![0.0f32; DIM];
        for &(i, x) in pairs {
            v[i] = x;
        }
        v
    }

    /// x[3] < 0.5 -> -1 | 2, NaN -> 7 (dedicated missing branch); second tree x[2567] < -1 ->
    /// 0.5 | 0.25, NaN -> left.
    fn two_trees() -> Model {
        model(
            0.125,
            vec![
                vec![
                    Node::Split {
                        feature: 3,
                        threshold: 0.5,
                        left: 1,
                        right: 2,
                        missing: 3,
                    },
                    Node::Leaf { value: -1.0 },
                    Node::Leaf { value: 2.0 },
                    Node::Leaf { value: 7.0 },
                ],
                vec![
                    Node::Split {
                        feature: (DIM - 1) as u32,
                        threshold: -1.0,
                        left: 1,
                        right: 2,
                        missing: 1,
                    },
                    Node::Leaf { value: 0.5 },
                    Node::Leaf { value: 0.25 },
                ],
            ],
        )
    }

    #[test]
    fn strict_less_than_goes_left() {
        let m = two_trees();
        // 0.49999997 < 0.5 -> left (-1); 0.5 is not < 0.5 -> right (2).
        assert_eq!(
            m.margin(&vec_with(&[(3, 0.499_999_97)])).unwrap(),
            0.125 - 1.0 + 0.25
        );
        assert_eq!(
            m.margin(&vec_with(&[(3, 0.5)])).unwrap(),
            0.125 + 2.0 + 0.25
        );
        // Second tree: -1 is not < -1 -> right; -1.0000001 -> left.
        assert_eq!(
            m.margin(&vec_with(&[(3, 1.0), (DIM - 1, -1.0)])).unwrap(),
            0.125 + 2.0 + 0.25
        );
        assert_eq!(
            m.margin(&vec_with(&[(3, 1.0), (DIM - 1, -1.000_000_1)]))
                .unwrap(),
            0.125 + 2.0 + 0.5
        );
    }

    #[test]
    fn nan_takes_the_missing_branch_and_infinities_compare() {
        let m = two_trees();
        assert_eq!(
            m.margin(&vec_with(&[(3, f32::NAN)])).unwrap(),
            0.125 + 7.0 + 0.25
        );
        assert_eq!(
            m.margin(&vec_with(&[(3, f32::NAN), (DIM - 1, f32::NAN)]))
                .unwrap(),
            0.125 + 7.0 + 0.5
        );
        assert_eq!(
            m.margin(&vec_with(&[(3, f32::NEG_INFINITY)])).unwrap(),
            0.125 - 1.0 + 0.25
        );
        assert_eq!(
            m.margin(&vec_with(&[(3, f32::INFINITY)])).unwrap(),
            0.125 + 2.0 + 0.25
        );
    }

    #[test]
    fn f32_value_is_widened_exactly() {
        // Threshold between two adjacent f32 values: only the exact f64 comparison separates them.
        let lo = 0.1f32;
        let hi = f32::from_bits(lo.to_bits() + 1);
        let threshold = (f64::from(lo) + f64::from(hi)) / 2.0;
        let m = model(
            0.0,
            vec![vec![
                Node::Split {
                    feature: 0,
                    threshold,
                    left: 1,
                    right: 2,
                    missing: 2,
                },
                Node::Leaf { value: -1.0 },
                Node::Leaf { value: 1.0 },
            ]],
        );
        assert_eq!(m.margin(&vec_with(&[(0, lo)])).unwrap(), -1.0);
        assert_eq!(m.margin(&vec_with(&[(0, hi)])).unwrap(), 1.0);
    }

    #[test]
    fn margin_is_summed_in_tree_order() {
        // f64 addition is not associative: the margin must be accumulated tree by tree.
        let m = model(
            1.0e6,
            vec![
                vec![Node::Leaf { value: 0.1 }],
                vec![Node::Leaf { value: 0.2 }],
                vec![Node::Leaf { value: 0.3 }],
            ],
        );
        let expected = ((1.0e6 + 0.1) + 0.2) + 0.3;
        assert_eq!(
            m.margin(&vec![0.0; DIM]).unwrap().to_bits(),
            f64::to_bits(expected)
        );
    }

    #[test]
    fn probability_is_the_logistic_of_the_margin() {
        let m = two_trees();
        let p = m.predict(&vec_with(&[(3, 1.0)])).unwrap();
        assert_eq!(p.margin, 2.375);
        assert_eq!(p.probability, 1.0 / (1.0 + (-2.375f64).exp()));
        assert_eq!(sigmoid(0.0), 0.5);
        assert!(sigmoid(-1.0e10) >= 0.0 && sigmoid(1.0e10) <= 1.0);
    }

    #[test]
    fn deep_tree_is_walked_iteratively() {
        // A chain of MAX_DEPTH splits; every value below all thresholds walks to the bottom.
        let depth = MAX_DEPTH as u32;
        let mut tree = Vec::new();
        for i in 0..depth {
            tree.push(Node::Split {
                feature: i % 7,
                threshold: 1.0,
                left: i + 1,
                right: depth + 1 + i,
                missing: depth + 1 + i,
            });
        }
        tree.push(Node::Leaf { value: 3.0 });
        for i in 0..depth {
            tree.push(Node::Leaf {
                value: -f64::from(i),
            });
        }
        let m = model(0.0, vec![tree]);
        assert_eq!(m.margin(&vec![0.0; DIM]).unwrap(), 3.0);
        assert_eq!(m.margin(&vec![2.0; DIM]).unwrap(), 0.0);
        assert_eq!(m.margin(&vec_with(&[(5, f32::NAN)])).unwrap(), -5.0);
    }

    #[test]
    fn wrong_length_is_an_error() {
        let m = two_trees();
        assert_eq!(
            m.margin(&[0.0; 3]),
            Err(EvalError::FeatureCount {
                expected: DIM,
                got: 3
            })
        );
        assert!(m.predict(&vec![0.0; DIM + 1]).is_err());
        assert!(!EvalError::Internal("x").to_string().is_empty());
    }
}
