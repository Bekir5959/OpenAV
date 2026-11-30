// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Shannon entropy with one fixed unit (P-VK-8 (c), D-137).
//!
//! A published ransomware defence compared thresholds and measurements in different scales; this
//! newtype is therefore the **only** way an entropy value crosses a crate boundary. The unit is
//! **bits per byte**, range `0.0 ..= 8.0`: a block of one repeated byte is 0, a block containing
//! every byte value equally often is 8, encrypted or compressed data is close to 8, English text
//! lies around 4–5. Values outside the range (and NaN) never construct, so a threshold written
//! in another scale (for example a fraction `0.9` meant as "90 %") is caught by the unit test
//! that pins the scale, and a value of 900 or −1 is rejected outright.

use serde::{Deserialize, Serialize};

/// Shannon entropy in bits per byte, always within `0.0 ..= 8.0`.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Entropy(f64);

/// Error for a value outside `0.0 ..= 8.0` (or NaN).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EntropyOutOfRange(pub f64);

impl std::fmt::Display for EntropyOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "entropy {} is outside 0.0..=8.0 bits per byte", self.0)
    }
}

impl std::error::Error for EntropyOutOfRange {}

impl TryFrom<f64> for Entropy {
    type Error = EntropyOutOfRange;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(EntropyOutOfRange(value))
    }
}

impl From<Entropy> for f64 {
    fn from(e: Entropy) -> Self {
        e.0
    }
}

impl std::fmt::Display for Entropy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:.2} bits/byte", self.0)
    }
}

impl Entropy {
    /// No information (a constant block or empty input).
    pub const ZERO: Self = Self(0.0);
    /// The maximum: every byte value equally frequent.
    pub const MAX: Self = Self(8.0);

    /// A value in bits per byte; `None` outside `0.0 ..= 8.0` or for NaN.
    #[must_use]
    pub fn new(bits_per_byte: f64) -> Option<Self> {
        (0.0..=8.0)
            .contains(&bits_per_byte)
            .then_some(Self(bits_per_byte))
    }

    /// A threshold constant. Out-of-range values are clamped into `0.0 ..= 8.0` (NaN becomes 0),
    /// so a constant can never leave the unit range; the crates that define thresholds pin
    /// every constant with a test against [`Entropy::new`].
    #[must_use]
    pub const fn threshold(bits_per_byte: f64) -> Self {
        if bits_per_byte >= 0.0 && bits_per_byte <= 8.0 {
            Self(bits_per_byte)
        } else if bits_per_byte > 8.0 {
            Self(8.0)
        } else {
            Self(0.0)
        }
    }

    /// The Shannon entropy of `bytes` (0 for empty input).
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::ZERO;
        }
        let mut counts = [0u64; 256];
        for &b in bytes {
            if let Some(c) = counts.get_mut(usize::from(b)) {
                *c = c.saturating_add(1);
            }
        }
        #[allow(clippy::cast_precision_loss)] // inputs are far below 2^52 bytes
        let total = bytes.len() as f64;
        let h: f64 = counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                #[allow(clippy::cast_precision_loss)]
                let p = c as f64 / total;
                -p * p.log2()
            })
            .sum();
        // Rounding can leave a hair outside the range (e.g. -0.0 or 8.000000000000002).
        Self(h.clamp(0.0, 8.0))
    }

    /// The value in bits per byte.
    #[must_use]
    pub const fn bits(self) -> f64 {
        self.0
    }

    /// `self - earlier` in bits per byte (negative when entropy fell).
    #[must_use]
    pub fn rise_from(self, earlier: Self) -> f64 {
        self.0 - earlier.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the unit (P-VK-8 (c)): constant block 0, uniform block 8, a fixed English text in a
    /// stated band, and nothing outside 0..=8 constructs.
    #[test]
    fn unit_is_bits_per_byte() {
        assert_eq!(Entropy::of(&[]), Entropy::ZERO);
        assert_eq!(Entropy::of(&[0x41; 4096]).bits(), 0.0);
        let uniform: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((Entropy::of(&uniform).bits() - 8.0).abs() < 1e-9);
        let text = b"The quick brown fox jumps over the lazy dog. Pack my box with five dozen \
                     liquor jugs. How vexingly quick daft zebras jump!";
        let e = Entropy::of(text).bits();
        assert!((3.9..=4.9).contains(&e), "English text: {e}");
        // Two equally frequent byte values: exactly one bit per byte.
        assert!((Entropy::of(b"abababab").bits() - 1.0).abs() < 1e-12);
        for bad in [-0.1, 8.0001, 900.0, f64::NAN, f64::INFINITY] {
            assert!(Entropy::new(bad).is_none(), "{bad}");
            assert!(Entropy::try_from(bad).is_err(), "{bad}");
        }
        assert_eq!(Entropy::new(0.0), Some(Entropy::ZERO));
        assert_eq!(Entropy::new(8.0), Some(Entropy::MAX));
        assert_eq!(Entropy::threshold(9.0), Entropy::MAX);
        assert_eq!(Entropy::threshold(-1.0), Entropy::ZERO);
        assert_eq!(Entropy::threshold(f64::NAN), Entropy::ZERO);
        assert!((Entropy::MAX.rise_from(Entropy::ZERO) - 8.0).abs() < f64::EPSILON);
    }

    #[test]
    fn serde_rejects_out_of_range_values() {
        assert_eq!(
            serde_json::from_str::<Entropy>("7.5").unwrap(),
            Entropy::new(7.5).unwrap()
        );
        assert!(serde_json::from_str::<Entropy>("8.5").is_err());
        assert!(serde_json::from_str::<Entropy>("-1").is_err());
        assert_eq!(
            serde_json::to_string(&Entropy::new(2.5).unwrap()).unwrap(),
            "2.5"
        );
    }
}
