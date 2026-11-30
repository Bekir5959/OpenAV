// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The hashing trick exactly as scikit-learn's `FeatureHasher` does it: MurmurHash3 x86_32
//! (seed 0) of the UTF-8 feature name, read as a signed 32-bit value `h`; the column is
//! `abs(h) % n` (with sklearn's definition for `h == i32::MIN`), and with `alternate_sign` the
//! value is negated for `h < 0`. Zero values are skipped; duplicates are summed in `f64`.

/// MurmurHash3 x86_32 (Austin Appleby's reference algorithm), the hash behind sklearn's
/// `murmurhash3_32`.
#[must_use]
pub fn murmurhash3_x86_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h1 = seed;
    let mut blocks = data.chunks_exact(4);
    for block in &mut blocks {
        let mut k1 = match block {
            [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => 0,
        };
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = blocks.remainder();
    if !tail.is_empty() {
        let mut k1 = 0u32;
        for (i, b) in tail.iter().enumerate() {
            k1 ^= u32::from(*b) << (8u32.saturating_mul(u32::try_from(i).unwrap_or(0)));
        }
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
    }
    // sklearn passes the length as a C `int`; truncation to 32 bits is the reference behaviour.
    #[allow(clippy::cast_possible_truncation)]
    {
        h1 ^= data.len() as u32;
    }
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

/// Column index and sign of one feature name for an `n`-column hasher (`n > 0`).
fn column(name: &[u8], n: usize) -> (usize, bool) {
    #[allow(clippy::cast_possible_wrap)]
    let h = murmurhash3_x86_32(name, 0) as i32;
    let n64 = n as u64;
    let index = if h == i32::MIN {
        2_147_483_647u64
            .saturating_sub(n64.saturating_sub(1))
            .checked_rem(n64)
            .unwrap_or(0)
    } else {
        u64::from(h.unsigned_abs()).checked_rem(n64).unwrap_or(0)
    };
    #[allow(clippy::cast_possible_truncation)]
    (index as usize, h >= 0)
}

/// An `n`-column `FeatureHasher` output (dense, `f64` like sklearn's default dtype).
#[derive(Debug, Clone)]
pub(crate) struct Hasher {
    cols: Vec<f64>,
    alternate_sign: bool,
}

impl Hasher {
    pub(crate) fn new(n: usize, alternate_sign: bool) -> Self {
        Self {
            cols: vec![0.0; n.max(1)],
            alternate_sign,
        }
    }

    /// `input_type="pair"` with a numeric value (a value of 0 is skipped, like sklearn).
    pub(crate) fn add_pair(&mut self, name: &str, value: f64) {
        if value == 0.0 {
            return;
        }
        let (idx, positive) = column(name.as_bytes(), self.cols.len());
        let v = if self.alternate_sign && !positive {
            -value
        } else {
            value
        };
        if let Some(slot) = self.cols.get_mut(idx) {
            *slot += v;
        }
    }

    /// `input_type="string"`: the pair `(name, 1)`.
    pub(crate) fn add_string(&mut self, name: &str) {
        self.add_pair(name, 1.0);
    }

    pub(crate) fn into_cols(self) -> Vec<f64> {
        self.cols
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference values from sklearn 1.9.1 `murmurhash3_32(key, seed, positive=True)`.
    #[test]
    fn murmur3_vectors() {
        let cases: [(&[u8], u32, u32); 10] = [
            (b"", 0, 0),
            (b"", 42, 142_593_372),
            (b"a", 0, 1_009_084_850),
            (b"ab", 0, 2_613_040_991),
            (b"abc", 0, 3_017_643_002),
            (b"abcd", 0, 1_139_631_978),
            (b"abcde", 0, 3_902_511_862),
            (b"foo", 0, 4_138_058_784),
            (b"foo", 42, 2_972_666_014),
            (b".text", 0, 2_197_013_155),
        ];
        for (key, seed, want) in cases {
            assert_eq!(murmurhash3_x86_32(key, seed), want, "{key:?} seed {seed}");
        }
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(murmurhash3_x86_32(&all, 0), 3_825_864_278);
        assert_eq!(murmurhash3_x86_32(&all, 42), 2_828_347_123);
    }

    #[test]
    fn hasher_skips_zero_and_applies_sign() {
        let mut h = Hasher::new(10, true);
        h.add_pair(".text", 0.0);
        assert!(h.clone().into_cols().iter().all(|v| *v == 0.0));
        // murmur(".text") = -2097954141 as i32: column 2097954141 % 10 = 1, negative sign.
        h.add_pair(".text", 3.0);
        let cols = h.into_cols();
        assert_eq!(cols[1], -3.0);
    }
}
