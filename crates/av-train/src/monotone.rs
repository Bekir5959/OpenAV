// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The feature set of the monotone second model (D-127, Incer et al. 2018 style).
//!
//! The model sees only features that appending bytes to a file (padding, overlay data) or adding
//! content (imports, sections, strings) can only leave unchanged or increase, and every one of
//! them is constrained to be monotonically *increasing* in the maliciousness score. An attacker
//! who can only add therefore cannot lower this model's score. Excluded are normalised values
//! (byte histograms, byte-entropy histogram, printable-character distribution), averages and
//! entropies (appended benign bytes dilute them), signed hashed groups (exports, section
//! name/size hashes, Rich header: adding an entry can lower a column), header and data-directory
//! fields (set, not accumulated), Authenticode (an appended certificate is not evidence of
//! anything) and the pefile warnings (padding can *remove* a truncation warning).
//!
//! Kept (1,368 of 2,568 dimensions):
//! * `general.size` (1),
//! * `strings`: `numstrings`, `printables` and the 77 regex match counts (79),
//! * `section`: number of sections, of zero-size, unnamed, RX and writable sections, and the
//!   overlay size (6),
//! * `imports`: import and library counts and both unsigned hashed presence groups (1,282).
//!
//! Known limit: printable bytes appended directly after a final printable run extend that run
//! instead of starting a new one, which can turn one regex match into a non-match (e.g. an IPv4
//! address followed by a digit); a separator byte avoids it, and the effect is at most one match
//! per regex.

use av_ml::features::GROUP_DIMS;

/// Offset of a feature group in the vector.
fn group_offset(name: &str) -> Option<usize> {
    let mut off = 0usize;
    for (g, n) in GROUP_DIMS {
        if g == name {
            return Some(off);
        }
        off = off.saturating_add(n);
    }
    None
}

/// Indices (into the 2,568-dimensional vector) of the monotone model's features, ascending.
pub fn monotone_features() -> Vec<usize> {
    let mut out = Vec::new();
    let mut add = |group: &str, local: &mut dyn Iterator<Item = usize>| {
        if let Some(off) = group_offset(group) {
            out.extend(local.map(|i| off.saturating_add(i)));
        }
    };
    add("general", &mut [0usize].into_iter());
    add("strings", &mut [0usize, 2].into_iter().chain(100..177));
    add("section", &mut (0..5).chain([221usize]));
    add("imports", &mut (0..1282));
    out
}

#[cfg(test)]
mod tests {
    use av_core::{Budget, ScanLimits};
    use av_ml::features::{DIM, extract, vectorize};
    use av_testkit::authenticode::{Bits, minimal_pe};

    use super::*;

    #[test]
    fn feature_set_shape() {
        let f = monotone_features();
        assert_eq!(f.len(), 1368);
        assert!(f.windows(2).all(|w| w[0] < w[1]));
        assert!(f.iter().all(|&i| i < DIM));
        // general.size, strings.numstrings, the first regex count, the overlay size, the last
        // imports column.
        for i in [0usize, 519, 619, 770 + 221, 994 + 1281] {
            assert!(f.contains(&i), "{i}");
        }
        assert_eq!(group_offset("pefilewarnings"), Some(DIM - 88));
        assert_eq!(group_offset("nope"), None);
    }

    /// Appending data never lowers a monotone feature.
    #[test]
    fn appending_never_decreases_the_monotone_features() {
        let budget = Budget::new(ScanLimits::default());
        let f = monotone_features();
        let mut base = minimal_pe(Bits::Pe64);
        base.extend_from_slice(b"\0http://example.com/a 10.1.2.3 HKEY_LOCAL_MACHINE\\x\0");
        let before = vectorize(&extract(&base, &budget).unwrap());
        let pads: [Vec<u8>; 4] = [
            vec![0u8; 4096],
            (0..65_536u32)
                .map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()[1])
                .collect(),
            b"\0benign text benign text http://example.org/ 192.168.0.1\0".repeat(50),
            vec![b'A'; 10_000],
        ];
        for pad in &pads {
            let mut padded = base.clone();
            padded.extend_from_slice(pad);
            let after = vectorize(&extract(&padded, &budget).unwrap());
            for &i in &f {
                assert!(
                    after[i] >= before[i],
                    "feature {i}: {} -> {}",
                    before[i],
                    after[i]
                );
            }
            // Something monotone actually grew (the size at least).
            assert!(after[0] > before[0]);
        }
    }
}
