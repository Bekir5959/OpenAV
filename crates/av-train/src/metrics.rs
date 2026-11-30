// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Evaluation metrics: ROC AUC and operating points at fixed false-positive rates.
//!
//! Scores are model margins (higher = more malicious). A sample is flagged when its margin is
//! `>= threshold`. The threshold for a target FPR `f` is the smallest margin that flags at most
//! `floor(f · benign)` benign samples: the next `f64` above the `(k+1)`-th largest benign margin,
//! so ties never push the FPR above the target.

use serde::Serialize;

/// ROC AUC by the Mann–Whitney rank statistic (ties get their average rank). `None` when one
/// class is empty.
pub fn roc_auc(scores: &[f64], labels: &[u8]) -> Option<f64> {
    let mut idx: Vec<usize> = (0..scores.len().min(labels.len())).collect();
    idx.sort_by(|&a, &b| {
        let (x, y) = (
            scores.get(a).copied().unwrap_or(0.0),
            scores.get(b).copied().unwrap_or(0.0),
        );
        x.total_cmp(&y)
    });
    let (mut pos, mut neg) = (0u64, 0u64);
    let mut rank_sum_pos = 0.0f64;
    let mut i = 0usize;
    while i < idx.len() {
        let s = idx
            .get(i)
            .and_then(|&k| scores.get(k))
            .copied()
            .unwrap_or(0.0);
        let mut j = i;
        while idx
            .get(j)
            .and_then(|&k| scores.get(k))
            .is_some_and(|v| v.total_cmp(&s).is_eq())
        {
            j = j.saturating_add(1);
        }
        // Ranks i+1 ..= j, average (i + 1 + j) / 2.
        let avg = (i as f64 + 1.0 + j as f64) / 2.0;
        for &k in idx.get(i..j).unwrap_or_default() {
            if labels.get(k) == Some(&1) {
                pos = pos.saturating_add(1);
                rank_sum_pos += avg;
            } else {
                neg = neg.saturating_add(1);
            }
        }
        i = j;
    }
    if pos == 0 || neg == 0 {
        return None;
    }
    let (p, n) = (pos as f64, neg as f64);
    Some((rank_sum_pos - p * (p + 1.0) / 2.0) / (p * n))
}

/// One operating point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct OperatingPoint {
    /// Requested FPR.
    pub target_fpr: f64,
    /// Margin threshold (`>=` flags).
    pub threshold: f64,
    /// Probability at the threshold.
    pub threshold_probability: f64,
    /// Achieved FPR.
    pub fpr: f64,
    /// TPR at the threshold.
    pub tpr: f64,
    /// Benign samples flagged.
    pub false_positives: u64,
}

/// The operating point for `target_fpr`. `None` when one class is empty.
pub fn at_fpr(scores: &[f64], labels: &[u8], target_fpr: f64) -> Option<OperatingPoint> {
    let mut benign: Vec<f64> = scores
        .iter()
        .zip(labels)
        .filter(|(_, l)| **l == 0)
        .map(|(s, _)| *s)
        .collect();
    let malicious: Vec<f64> = scores
        .iter()
        .zip(labels)
        .filter(|(_, l)| **l == 1)
        .map(|(s, _)| *s)
        .collect();
    if benign.is_empty() || malicious.is_empty() {
        return None;
    }
    benign.sort_by(|a, b| b.total_cmp(a));
    let allowed = (target_fpr * benign.len() as f64).floor();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let k = allowed.max(0.0) as usize;
    let threshold = match benign.get(k) {
        Some(b) => b.next_up(),
        None => f64::NEG_INFINITY,
    };
    Some(point(&benign, &malicious, target_fpr, threshold))
}

fn point(benign: &[f64], malicious: &[f64], target_fpr: f64, threshold: f64) -> OperatingPoint {
    let fp = benign.iter().filter(|&&s| s >= threshold).count() as u64;
    let tp = malicious.iter().filter(|&&s| s >= threshold).count() as u64;
    OperatingPoint {
        target_fpr,
        threshold,
        threshold_probability: av_ml::eval::sigmoid(threshold),
        fpr: fp as f64 / benign.len().max(1) as f64,
        tpr: tp as f64 / malicious.len().max(1) as f64,
        false_positives: fp,
    }
}

/// Fraction of `scores` at or above `threshold`.
pub fn detection_rate(scores: &[f64], threshold: f64) -> f64 {
    if scores.is_empty() {
        return 0.0;
    }
    scores.iter().filter(|&&s| s >= threshold).count() as f64 / scores.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auc_values() {
        assert_eq!(roc_auc(&[0.1, 0.2, 0.8, 0.9], &[0, 0, 1, 1]), Some(1.0));
        assert_eq!(roc_auc(&[0.9, 0.8, 0.2, 0.1], &[0, 0, 1, 1]), Some(0.0));
        assert_eq!(roc_auc(&[0.5, 0.5, 0.5, 0.5], &[0, 1, 0, 1]), Some(0.5));
        // One inversion out of 4 pairs.
        assert_eq!(roc_auc(&[0.1, 0.6, 0.5, 0.9], &[0, 0, 1, 1]), Some(0.75));
        assert_eq!(roc_auc(&[0.1, 0.2], &[1, 1]), None);
    }

    #[test]
    fn operating_points() {
        // 10 benign 0..9, 4 malicious 5, 8, 9.5, 20.
        let mut s: Vec<f64> = (0..10).map(f64::from).collect();
        let mut l = vec![0u8; 10];
        s.extend([5.0, 8.0, 9.5, 20.0]);
        l.extend([1, 1, 1, 1]);
        let p = at_fpr(&s, &l, 0.1).unwrap(); // one FP allowed: threshold just above 8
        assert_eq!(p.threshold, 8.0f64.next_up());
        assert_eq!(p.false_positives, 1);
        assert_eq!(p.fpr, 0.1);
        assert_eq!(p.tpr, 0.5);
        let p = at_fpr(&s, &l, 0.0).unwrap(); // no FP: just above 9
        assert_eq!(p.false_positives, 0);
        assert_eq!(p.tpr, 0.5);
        let p = at_fpr(&s, &l, 1.0).unwrap(); // everything allowed
        assert_eq!(p.threshold, f64::NEG_INFINITY);
        assert_eq!(p.tpr, 1.0);
        // Ties at the cut never exceed the target.
        let p = at_fpr(&[1.0, 1.0, 1.0, 2.0], &[0, 0, 0, 1], 0.5).unwrap();
        assert_eq!(p.false_positives, 0);
        assert_eq!(p.tpr, 1.0);
        assert_eq!(detection_rate(&[1.0, 2.0, 3.0], 2.0), 2.0 / 3.0);
        assert_eq!(detection_rate(&[], 2.0), 0.0);
    }
}
