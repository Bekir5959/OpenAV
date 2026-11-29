// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Chunk planner: splits a region into bounded, overlapping read windows.
//!
//! With a step of `chunk - overlap`, every byte range of length `<= overlap` lies completely inside
//! at least one chunk, so a rule string of up to `overlap` bytes that crosses a chunk border is
//! still found (proved in the unit tests by exhaustive checking on small sizes).

/// Iterator over `(offset, len)` windows covering `0..size`.
#[derive(Debug, Clone)]
pub struct Chunks {
    size: u64,
    chunk: u64,
    step: u64,
    next: Option<u64>,
}

/// Plans the chunks for a region of `size` bytes. `chunk` is clamped to at least 2 and `overlap`
/// to at most `chunk / 2`, so the step is always positive and the plan terminates.
#[must_use]
pub fn chunks(size: u64, chunk: u64, overlap: u64) -> Chunks {
    let chunk = chunk.max(2);
    let overlap = overlap.min(chunk / 2);
    Chunks {
        size,
        chunk,
        step: chunk.saturating_sub(overlap).max(1),
        next: (size > 0).then_some(0),
    }
}

impl Iterator for Chunks {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        let offset = self.next?;
        let len = self.chunk.min(self.size.saturating_sub(offset));
        let end = offset.saturating_add(len);
        self.next = if end >= self.size {
            None
        } else {
            offset.checked_add(self.step)
        };
        Some((offset, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_everything_and_terminates() {
        assert_eq!(chunks(0, 10, 2).count(), 0);
        assert_eq!(chunks(5, 10, 2).collect::<Vec<_>>(), [(0, 5)]);
        assert_eq!(chunks(10, 10, 2).collect::<Vec<_>>(), [(0, 10)]);
        assert_eq!(chunks(11, 10, 2).collect::<Vec<_>>(), [(0, 10), (8, 3)]);
        assert_eq!(
            chunks(26, 10, 2).collect::<Vec<_>>(),
            [(0, 10), (8, 10), (16, 10)]
        );
        // Degenerate parameters are clamped instead of looping forever.
        assert_eq!(
            chunks(4, 0, 100).collect::<Vec<_>>(),
            [(0, 2), (1, 2), (2, 2)]
        );
        assert!(chunks(u64::MAX, u64::MAX, 0).count() == 1);
    }

    #[test]
    fn every_short_range_fits_into_one_chunk() {
        for size in 1..60u64 {
            for chunk in 2..12u64 {
                for overlap in 0..=chunk / 2 {
                    let plan: Vec<_> = chunks(size, chunk, overlap).collect();
                    assert_eq!(plan.first().map(|c| c.0), Some(0));
                    let last = plan.last().copied().unwrap();
                    assert_eq!(last.0 + last.1, size);
                    // Ranges up to `overlap` bytes (and single bytes when there is no overlap).
                    for len in 1..=overlap.max(1).min(size) {
                        for start in 0..=size - len {
                            assert!(
                                plan.iter()
                                    .any(|&(o, l)| o <= start && start + len <= o + l),
                                "size {size} chunk {chunk} overlap {overlap}: [{start}, +{len})"
                            );
                        }
                    }
                }
            }
        }
    }
}
