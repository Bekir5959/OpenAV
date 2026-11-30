// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Floating-point helpers that reproduce the exact arithmetic of the reference implementation
//! (CPython + NumPy as used by thrember):
//!
//! * NumPy's `add.reduce` over a contiguous float array is a *pairwise* sum (blocks of eight
//!   accumulators, split at multiples of eight above 128 elements) added to the identity `0.0`.
//!   Feature normalisation divides by such a sum, so the order matters once counts exceed 2^24.
//! * pefile's / thrember's Shannon entropy iterates a `collections.Counter`, i.e. byte values in
//!   the order of their **first occurrence**, and uses `math.log(p, 2)` = `log(p) / log(2)`.
//! * `log`/`log2`/`log2f` are the ARM optimized-routines algorithms glibc ships, ported in
//!   `arm_log` so results are identical on every host (D-121).

/// NumPy's pairwise summation for `f32` (`FLOAT_pairwise_sum`) plus the reduction identity.
pub(crate) fn np_sum_f32(a: &[f32]) -> f32 {
    0.0 + pairwise_f32(a)
}

/// NumPy's pairwise summation for `f64` (`DOUBLE_pairwise_sum`) plus the reduction identity.
pub(crate) fn np_sum_f64(a: &[f64]) -> f64 {
    0.0 + pairwise_f64(a)
}

macro_rules! pairwise {
    ($name:ident, $t:ty) => {
        fn $name(a: &[$t]) -> $t {
            let n = a.len();
            if n < 8 {
                let mut res: $t = -0.0;
                for v in a {
                    res += *v;
                }
                res
            } else if n <= 128 {
                let mut r = [0.0 as $t; 8];
                let (head, rest) = a.split_at(8);
                for (acc, v) in r.iter_mut().zip(head) {
                    *acc = *v;
                }
                let mut blocks = rest.chunks_exact(8);
                for block in &mut blocks {
                    for (acc, v) in r.iter_mut().zip(block) {
                        *acc += *v;
                    }
                }
                let [r0, r1, r2, r3, r4, r5, r6, r7] = r;
                let mut res = ((r0 + r1) + (r2 + r3)) + ((r4 + r5) + (r6 + r7));
                for v in blocks.remainder() {
                    res += *v;
                }
                res
            } else {
                let mut n2 = n / 2;
                n2 = n2.saturating_sub(n2 % 8);
                let (lo, hi) = a.split_at(n2);
                $name(lo) + $name(hi)
            }
        }
    };
}

pairwise!(pairwise_f32, f32);
pairwise!(pairwise_f64, f64);

use super::arm_log;

/// `math.log(x, 2)` as CPython computes it: `log(x) / log(2)`.
pub(crate) fn py_log2(x: f64) -> f64 {
    arm_log::log(x) / arm_log::log(2.0)
}

/// pefile's `entropy_H` / thrember's `GeneralFileInfo` entropy: counts per byte value summed in
/// first-occurrence order (`Counter` iteration order). Empty data gives `0.0`.
pub(crate) fn py_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    let mut order: Vec<u8> = Vec::with_capacity(256);
    for &b in data {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            if *slot == 0 {
                order.push(b);
            }
            *slot = slot.saturating_add(1);
        }
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for b in order {
        let count = counts.get(usize::from(b)).copied().unwrap_or(0);
        let p = count as f64 / len;
        entropy -= p * py_log2(p);
    }
    entropy
}

/// Python's `int / int` (true division) for the non-negative integers used here (< 2^53, where
/// the conversion is exact and the division correctly rounded, like CPython's).
pub(crate) fn py_div(a: u64, b: u64) -> f64 {
    a as f64 / b as f64
}

/// NumPy `float32` `log2` (non-SVML build: the C library's `log2f`).
pub(crate) fn log2_f32(x: f32) -> f32 {
    arm_log::log2f(x)
}

/// NumPy `float64` `log2` (non-SVML build: the C library's `log2`).
pub(crate) fn log2_f64(x: f64) -> f64 {
    arm_log::log2(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairwise_matches_sequential_for_small_exact_inputs() {
        let a: Vec<f32> = (0..300).map(|i| i as f32).collect();
        assert_eq!(np_sum_f32(&a), 44850.0);
        assert_eq!(np_sum_f32(&[]), 0.0);
        assert_eq!(np_sum_f64(&[-0.0]).to_bits(), 0.0f64.to_bits());
    }

    #[test]
    fn pairwise_blocking_differs_from_sequential_like_numpy() {
        // 2^24 followed by 255 ones: numpy 2.5 `np.float32` array `.sum()` gives 16777456
        // (the accumulator holding 2^24 absorbs its 15 ones), a sequential sum 16777216.
        let mut a = vec![1.0f32; 256];
        a[0] = 16_777_216.0;
        assert_eq!(np_sum_f32(&a), 16_777_456.0);
        let seq: f32 = a.iter().fold(0.0, |s, v| s + v);
        assert_eq!(seq, 16_777_216.0);
    }

    #[test]
    fn entropy_of_uniform_bytes() {
        let data: Vec<u8> = (0..=255u8).collect();
        assert_eq!(py_entropy(&data), 8.0);
        assert_eq!(py_entropy(b"aaaa"), 0.0);
    }
}
