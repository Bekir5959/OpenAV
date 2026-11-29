// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Deterministic integer pHash (D-77): the same pixels give the same 64-bit hash on every
//! platform, so reference hashes made on one machine match on another.
//!
//! 1. Composite on white: `c' = (c·a + 255·(255 − a) + 127) / 255`.
//! 2. Grey: `(299 R + 587 G + 114 B) / 1000`.
//! 3. Area-average to 32 × 32 (exact rational box coverage in both directions; for an image
//!    smaller than 32 pixels this replicates pixels), kept with 4 fractional bits.
//! 4. Separable, unnormalized DCT-II restricted to the 8 lowest frequencies per axis, with the
//!    hard-coded Q14 cosine table [`COS_Q14`]; all sums in `i64`.
//! 5. The top-left 8 × 8 coefficients; the threshold is the median of the 63 AC coefficients
//!    (the 32nd smallest); bit `63 − (8·v + u)` is set when coefficient `(v, u)` is greater.
//!    The DC bit (bit 63) is always 0.
//! 6. Near-flat images (sum of the AC magnitudes below [`MIN_AC_ENERGY`] grey levels) get no
//!    hash, so that blank or almost blank icons never collide.

use super::Rgba;

/// Side of the reduced image.
pub const SIDE: usize = 32;
/// Frequencies kept per axis.
pub const LOW: usize = 8;
/// Smallest sum of the 63 AC coefficient magnitudes, in grey levels of amplitude, for which a
/// hash is produced (see the module documentation).
pub const MIN_AC_ENERGY: u64 = 16;
/// Fractional bits of the reduced image (values 0 ..= 255 · 16).
const FRACTION: u64 = 16;
/// A coefficient of a cosine of amplitude 1 grey level is about `16 · 16 · 2^14 · 2^14 · 16`
/// (the four factors: half the side per axis, Q14 per axis, the fractional bits), i.e. 2^40.
const ENERGY_SHIFT: u32 = 40;

/// `round(cos((2x + 1) · u · π / 64) · 2^14)` for `u` in 0..8 and `x` in 0..32 (checked
/// against `f64::cos` by a unit test).
pub const COS_Q14: [[i32; SIDE]; LOW] = [
    [
        16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384,
        16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384, 16384,
        16384, 16384, 16384, 16384, 16384, 16384,
    ],
    [
        16364, 16207, 15893, 15426, 14811, 14053, 13160, 12140, 11003, 9760, 8423, 7005, 5520,
        3981, 2404, 804, -804, -2404, -3981, -5520, -7005, -8423, -9760, -11003, -12140, -13160,
        -14053, -14811, -15426, -15893, -16207, -16364,
    ],
    [
        16305, 15679, 14449, 12665, 10394, 7723, 4756, 1606, -1606, -4756, -7723, -10394, -12665,
        -14449, -15679, -16305, -16305, -15679, -14449, -12665, -10394, -7723, -4756, -1606, 1606,
        4756, 7723, 10394, 12665, 14449, 15679, 16305,
    ],
    [
        16207, 14811, 12140, 8423, 3981, -804, -5520, -9760, -13160, -15426, -16364, -15893,
        -14053, -11003, -7005, -2404, 2404, 7005, 11003, 14053, 15893, 16364, 15426, 13160, 9760,
        5520, 804, -3981, -8423, -12140, -14811, -16207,
    ],
    [
        16069, 13623, 9102, 3196, -3196, -9102, -13623, -16069, -16069, -13623, -9102, -3196, 3196,
        9102, 13623, 16069, 16069, 13623, 9102, 3196, -3196, -9102, -13623, -16069, -16069, -13623,
        -9102, -3196, 3196, 9102, 13623, 16069,
    ],
    [
        15893, 12140, 5520, -2404, -9760, -14811, -16364, -14053, -8423, -804, 7005, 13160, 16207,
        15426, 11003, 3981, -3981, -11003, -15426, -16207, -13160, -7005, 804, 8423, 14053, 16364,
        14811, 9760, 2404, -5520, -12140, -15893,
    ],
    [
        15679, 10394, 1606, -7723, -14449, -16305, -12665, -4756, 4756, 12665, 16305, 14449, 7723,
        -1606, -10394, -15679, -15679, -10394, -1606, 7723, 14449, 16305, 12665, 4756, -4756,
        -12665, -16305, -14449, -7723, 1606, 10394, 15679,
    ],
    [
        15426, 8423, -2404, -12140, -16364, -13160, -3981, 7005, 14811, 15893, 9760, -804, -11003,
        -16207, -14053, -5520, 5520, 14053, 16207, 11003, 804, -9760, -15893, -14811, -7005, 3981,
        13160, 16364, 12140, 2404, -8423, -15426,
    ],
];

/// Grey value (0 ..= 255) of every pixel, composited on white.
// Every operand is a byte value, so each product and sum is below 2^20.
#[allow(clippy::arithmetic_side_effects)]
fn grey(img: &Rgba) -> Vec<u32> {
    img.pixels
        .chunks_exact(4)
        .map(|p| {
            let &[r, g, b, a] = p else { return 255 };
            let [r, g, b, a] = [r, g, b, a].map(u32::from);
            let on_white = |c: u32| (c * a + 255 * (255 - a) + 127) / 255;
            (299 * on_white(r) + 587 * on_white(g) + 114 * on_white(b)) / 1000
        })
        .collect()
}

/// Coverage of target cell `t` (of [`SIDE`]) by source pixel `s` (of `n`), in units of
/// 1/`SIDE` source pixel: the overlap of `[t·n, (t+1)·n)` and `[s·SIDE, (s+1)·SIDE)`. The
/// coverages of one target cell add up to `n`.
// `t < SIDE`, `s < n ≤ 512`: every value is below 2^15.
#[allow(clippy::arithmetic_side_effects)]
fn coverage(t: usize, s: usize, n: usize) -> u64 {
    let (a0, a1) = (t * n, (t + 1) * n);
    let (b0, b1) = (s * SIDE, (s + 1) * SIDE);
    a1.min(b1).saturating_sub(a0.max(b0)) as u64
}

/// The source pixels that can cover target cell `t`.
// Same bounds as `coverage`.
#[allow(clippy::arithmetic_side_effects)]
fn span(t: usize, n: usize) -> std::ops::Range<usize> {
    (t * n / SIDE)..((t + 1) * n).div_ceil(SIDE).min(n)
}

/// Area-average of the grey image to [`SIDE`] × [`SIDE`], values 0 ..= 255 · [`FRACTION`].
// Grey ≤ 255, coverages per axis sum to w resp. h ≤ 512: sums stay below 2^36 in `u64`.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
fn reduce(grey: &[u32], w: usize, h: usize) -> [[i64; SIDE]; SIDE] {
    let mut rows = vec![[0u64; SIDE]; h];
    for (y, row) in rows.iter_mut().enumerate() {
        let line = grey.get(y * w..(y + 1) * w).unwrap_or_default();
        for (tx, cell) in row.iter_mut().enumerate() {
            *cell = span(tx, w)
                .map(|sx| u64::from(line.get(sx).copied().unwrap_or(0)) * coverage(tx, sx, w))
                .sum();
        }
    }
    let area = (w * h) as u64;
    let mut out = [[0i64; SIDE]; SIDE];
    for (ty, out_row) in out.iter_mut().enumerate() {
        for (tx, cell) in out_row.iter_mut().enumerate() {
            let sum: u64 = span(ty, h)
                .map(|sy| {
                    rows.get(sy).and_then(|r| r.get(tx)).copied().unwrap_or(0) * coverage(ty, sy, h)
                })
                .sum();
            // ≤ 255 · 16: always fits.
            *cell = ((sum * FRACTION + area / 2) / area) as i64;
        }
    }
    out
}

/// The 8 × 8 lowest DCT-II coefficients of the reduced image, `[v][u]`.
// Inputs ≤ 4080, table entries ≤ 2^14, 32 terms per pass: |row sums| < 2^31, |coefficients|
// < 2^50 — far inside `i64`.
#[allow(clippy::arithmetic_side_effects)]
fn dct(img: &[[i64; SIDE]; SIDE]) -> [[i64; LOW]; LOW] {
    let mut rows = [[0i64; LOW]; SIDE];
    for (out_row, row) in rows.iter_mut().zip(img) {
        for (cell, cos) in out_row.iter_mut().zip(&COS_Q14) {
            *cell = row.iter().zip(cos).map(|(p, c)| p * i64::from(*c)).sum();
        }
    }
    let mut out = [[0i64; LOW]; LOW];
    for (out_row, cos) in out.iter_mut().zip(&COS_Q14) {
        for (u, cell) in out_row.iter_mut().enumerate() {
            *cell = rows
                .iter()
                .zip(cos)
                .map(|(r, c)| r.get(u).copied().unwrap_or(0) * i64::from(*c))
                .sum();
        }
    }
    out
}

/// The pHash of `img`, or `None` for a near-flat image.
#[must_use]
// `v, u < 8` index the fixed 8 × 8 array; the energy sum adds 63 magnitudes < 2^50.
#[allow(clippy::arithmetic_side_effects)]
pub fn phash(img: &Rgba) -> Option<u64> {
    let w = usize::try_from(img.width).ok()?;
    let h = usize::try_from(img.height).ok()?;
    if w == 0 || h == 0 || img.pixels.len() != w.checked_mul(h)?.checked_mul(4)? {
        return None;
    }
    let coefficients = dct(&reduce(&grey(img), w, h));
    let mut ac: Vec<i64> = Vec::with_capacity(LOW * LOW - 1);
    for (v, row) in coefficients.iter().enumerate() {
        for (u, c) in row.iter().enumerate() {
            if (v, u) != (0, 0) {
                ac.push(*c);
            }
        }
    }
    let energy = ac.iter().map(|c| c.unsigned_abs()).sum::<u64>() >> ENERGY_SHIFT;
    if energy < MIN_AC_ENERGY {
        return None;
    }
    let mut sorted = ac;
    sorted.sort_unstable();
    let median = *sorted.get((LOW * LOW - 1) / 2)?;
    let mut hash = 0u64;
    for (v, row) in coefficients.iter().enumerate() {
        for (u, c) in row.iter().enumerate() {
            if (v, u) != (0, 0) && *c > median {
                hash |= 1u64 << (63 - (v * LOW + u));
            }
        }
    }
    Some(hash)
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]
mod tests {
    use super::*;

    #[test]
    fn cosine_table_matches_f64_cos() {
        for (u, row) in COS_Q14.iter().enumerate() {
            for (x, &c) in row.iter().enumerate() {
                let want =
                    ((2 * x + 1) as f64 * u as f64 * std::f64::consts::PI / 64.0).cos() * 16384.0;
                assert_eq!(f64::from(c), want.round(), "u={u} x={x}");
            }
        }
    }

    fn image(w: u32, h: u32, f: impl Fn(u32, u32) -> [u8; 4]) -> Rgba {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                pixels.extend_from_slice(&f(x, y));
            }
        }
        Rgba {
            width: w,
            height: h,
            pixels,
        }
    }

    #[test]
    fn coverage_sums_to_the_source_size() {
        for n in [1usize, 7, 16, 31, 32, 33, 48, 256, 512] {
            for t in 0..SIDE {
                let total: u64 = span(t, n).map(|s| coverage(t, s, n)).sum();
                assert_eq!(total, n as u64, "n={n} t={t}");
                let all: u64 = (0..n).map(|s| coverage(t, s, n)).sum();
                assert_eq!(all, total, "span covers every contributing pixel");
            }
        }
    }

    #[test]
    fn flat_and_near_flat_images_have_no_hash() {
        assert_eq!(phash(&image(32, 32, |_, _| [255, 255, 255, 255])), None);
        assert_eq!(phash(&image(48, 48, |_, _| [10, 200, 30, 255])), None);
        // Fully transparent = white.
        assert_eq!(phash(&image(16, 16, |x, _| [x as u8 * 16, 0, 0, 0])), None);
        // ±2 grey levels of checkerboard noise.
        assert_eq!(
            phash(&image(64, 64, |x, y| {
                let v = if (x + y) % 2 == 0 { 128 } else { 130 };
                [v, v, v, 255]
            })),
            None
        );
    }

    /// A dark, off-centre rectangle on white (`(x0, y0)` .. `(x1, y1)` of a 32 × 32 grid,
    /// scaled to `side`).
    fn rect(side: u32, x0: u32, y0: u32, x1: u32, y1: u32) -> Rgba {
        image(side, side, |x, y| {
            let (gx, gy) = (x * 32 / side, y * 32 / side);
            if (x0..x1).contains(&gx) && (y0..y1).contains(&gy) {
                [20, 20, 20, 255]
            } else {
                [255; 4]
            }
        })
    }

    #[test]
    fn structure_gives_a_hash_with_dc_bit_clear() {
        let h = phash(&rect(32, 4, 6, 14, 22)).unwrap();
        assert_eq!(h >> 63, 0);
        assert!(
            h.count_ones() <= 31,
            "at most 31 coefficients are above the median"
        );
        // Same picture at other sizes: the same or almost the same hash.
        for side in [16, 64, 128, 256] {
            let d = (phash(&rect(side, 4, 6, 14, 22)).unwrap() ^ h).count_ones();
            assert!(d <= 2, "side {side}: distance {d}");
        }
        // The point reflection flips every coefficient with u + v odd: very different.
        let reflected = phash(&rect(32, 18, 10, 28, 26)).unwrap();
        assert!((reflected ^ h).count_ones() > 6);
    }

    #[test]
    fn inconsistent_buffers_have_no_hash() {
        let mut img = image(8, 8, |x, _| [x as u8 * 30, 0, 0, 255]);
        img.pixels.pop();
        assert_eq!(phash(&img), None);
        assert_eq!(
            phash(&Rgba {
                width: 0,
                height: 0,
                pixels: Vec::new()
            }),
            None
        );
    }
}
