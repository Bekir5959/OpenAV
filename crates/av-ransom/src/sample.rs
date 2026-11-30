// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded content sampling and content evidence (P-VK-7/8, D-140).
//!
//! The embedder samples a file through a handle it opened itself (sensors never open files,
//! D-41): the first [`HEAD_BYTES`], a block in the middle and the last block, so a large file
//! costs at most [`MAX_SAMPLE_BYTES`] of reading. From the sample it keeps the signature type and
//! the entropy ([`av_core::Entropy`], bits per byte).
//!
//! [`assess`] compares a file's current state with what it was (a baseline or backup sample) or,
//! when no earlier state is known, with what its original extension claims. Evidence of an
//! encryption-like change is:
//!
//! * **magic lost** — the earlier state had a signature and the current one has none or another;
//! * **magic mismatch** — no earlier state, but the original extension claims a typed format
//!   whose signature is missing now (`report.pdf` that no longer starts with `%PDF-`);
//! * **entropy rise** — at least [`ENTROPY_RISE_MIN`] bits per byte more than before and at
//!   least [`ENTROPY_AFTER_MIN`] now (Base64-armoured ciphertext sits near 6.0, raw ciphertext
//!   near 8.0);
//! * **high-entropy text** — no earlier state, the extension claims a text format, and the
//!   content is at least [`TEXT_ENTROPY_MAX`] bits per byte.
//!
//! Files shorter than [`MIN_EVIDENCE_SIZE`] give no evidence (too little data to judge).

use std::io::{self, Read, Seek, SeekFrom};

use av_core::Entropy;
use serde::{Deserialize, Serialize};

use crate::magic::{self, Claim, Magic};

/// Bytes read from the start of a file.
pub const HEAD_BYTES: usize = 64 * 1024;
/// Bytes read from the middle and from the end of a file larger than the head.
pub const BLOCK_BYTES: usize = 16 * 1024;
/// Most bytes one sample reads.
pub const MAX_SAMPLE_BYTES: usize = HEAD_BYTES + 2 * BLOCK_BYTES;
/// Minimum entropy rise (bits per byte) that counts as evidence.
pub const ENTROPY_RISE_MIN: f64 = 1.0;
/// Minimum entropy after a rise that counts as evidence.
pub const ENTROPY_AFTER_MIN: Entropy = Entropy::threshold(5.5);
/// Text content at or above this entropy is not plausible text.
pub const TEXT_ENTROPY_MAX: Entropy = Entropy::threshold(5.7);
/// Files shorter than this give no content evidence.
pub const MIN_EVIDENCE_SIZE: u64 = 64;

/// What a sample says about a file.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ContentState {
    /// File size in bytes.
    pub size: u64,
    /// Signature type of the head, if recognised.
    pub magic: Option<Magic>,
    /// Entropy of the sampled bytes.
    pub entropy: Entropy,
}

/// Samples an in-memory buffer (tests, small files).
#[must_use]
pub fn sample_bytes(data: &[u8]) -> ContentState {
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if data.len() <= HEAD_BYTES {
        return ContentState {
            size,
            magic: magic::detect(data),
            entropy: Entropy::of(data),
        };
    }
    let head = data.get(..HEAD_BYTES).unwrap_or(data);
    let mid_start = (data.len() / 2).saturating_sub(BLOCK_BYTES / 2);
    let mid = data
        .get(mid_start..mid_start.saturating_add(BLOCK_BYTES).min(data.len()))
        .unwrap_or_default();
    let tail = data
        .get(data.len().saturating_sub(BLOCK_BYTES)..)
        .unwrap_or_default();
    let mut joined = Vec::with_capacity(MAX_SAMPLE_BYTES);
    joined.extend_from_slice(head);
    joined.extend_from_slice(mid);
    joined.extend_from_slice(tail);
    ContentState {
        size,
        magic: magic::detect(head),
        entropy: Entropy::of(&joined),
    }
}

/// Samples a file through an open reader of known `size`: at most [`MAX_SAMPLE_BYTES`] are
/// read. A file that shrinks while it is read is sampled as far as it goes.
///
/// # Errors
/// I/O errors from seeking or reading.
pub fn sample_reader<R: Read + Seek>(r: &mut R, size: u64) -> io::Result<ContentState> {
    let head_len = u64::try_from(HEAD_BYTES).unwrap_or(u64::MAX);
    let block = u64::try_from(BLOCK_BYTES).unwrap_or(u64::MAX);
    let mut buf = Vec::with_capacity(MAX_SAMPLE_BYTES);
    r.seek(SeekFrom::Start(0))?;
    r.by_ref().take(head_len).read_to_end(&mut buf)?;
    let magic = magic::detect(&buf);
    if size > head_len {
        let mid = (size / 2).saturating_sub(block / 2).max(head_len);
        let tail = size.saturating_sub(block).max(mid.saturating_add(block));
        for off in [mid, tail] {
            if off >= size {
                continue;
            }
            r.seek(SeekFrom::Start(off))?;
            r.by_ref().take(block).read_to_end(&mut buf)?;
        }
    }
    Ok(ContentState {
        size,
        magic,
        entropy: Entropy::of(&buf),
    })
}

/// Why a change looks encryption-like.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContentEvidence {
    /// The earlier state had a signature; now it has none or another one.
    MagicLost {
        /// Earlier type.
        before: Magic,
        /// Current type.
        after: Option<Magic>,
    },
    /// No earlier state; the original extension claims a type whose signature is missing.
    MagicMismatch {
        /// Type the extension claims.
        claimed: Magic,
        /// Current type.
        found: Option<Magic>,
    },
    /// Entropy rose by at least [`ENTROPY_RISE_MIN`] to at least [`ENTROPY_AFTER_MIN`].
    EntropyRise {
        /// Earlier entropy.
        before: Entropy,
        /// Current entropy.
        after: Entropy,
    },
    /// No earlier state; a text extension with non-text entropy.
    HighEntropyText {
        /// Current entropy.
        after: Entropy,
    },
}

/// Content evidence for a file now in state `after`, whose original name had extension
/// `original_ext` and whose earlier state (baseline/backup) was `before`, if known.
#[must_use]
pub fn assess(
    original_ext: &str,
    before: Option<&ContentState>,
    after: &ContentState,
) -> Option<ContentEvidence> {
    if after.size < MIN_EVIDENCE_SIZE {
        return None;
    }
    match before {
        Some(b) if b.size >= MIN_EVIDENCE_SIZE => {
            if let Some(bm) = b.magic
                && after.magic != Some(bm)
            {
                return Some(ContentEvidence::MagicLost {
                    before: bm,
                    after: after.magic,
                });
            }
            if after.entropy.rise_from(b.entropy) >= ENTROPY_RISE_MIN
                && after.entropy >= ENTROPY_AFTER_MIN
            {
                return Some(ContentEvidence::EntropyRise {
                    before: b.entropy,
                    after: after.entropy,
                });
            }
            None
        }
        _ => match magic::claim(original_ext) {
            Claim::Typed(claimed) if after.magic != Some(claimed) => {
                Some(ContentEvidence::MagicMismatch {
                    claimed,
                    found: after.magic,
                })
            }
            Claim::Text if after.entropy >= TEXT_ENTROPY_MAX && after.magic.is_none() => {
                Some(ContentEvidence::HighEntropyText {
                    after: after.entropy,
                })
            }
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(n: usize, mut seed: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed.to_le_bytes()[0]
            })
            .collect()
    }

    fn text(n: usize) -> Vec<u8> {
        b"Quarterly report: revenue grew in every region, costs stayed flat. "
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    #[test]
    fn thresholds_are_in_bits_per_byte() {
        assert_eq!(Entropy::new(5.5), Some(ENTROPY_AFTER_MIN));
        assert_eq!(Entropy::new(5.7), Some(TEXT_ENTROPY_MAX));
    }

    #[test]
    fn encryption_like_changes_give_evidence() {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        pdf.extend(text(4000));
        let before = sample_bytes(&pdf);
        let enc = sample_bytes(&noise(4009, 7));
        assert!(matches!(
            assess("pdf", Some(&before), &enc),
            Some(ContentEvidence::MagicLost {
                before: Magic::Pdf,
                ..
            })
        ));
        // No earlier state: the extension's claim is used.
        assert!(matches!(
            assess("pdf", None, &enc),
            Some(ContentEvidence::MagicMismatch { .. })
        ));
        assert!(matches!(
            assess("txt", None, &enc),
            Some(ContentEvidence::HighEntropyText { .. })
        ));
        // Base64-armoured ciphertext of a text file: entropy rise from ~4.4 to ~6.0.
        let plain = sample_bytes(&text(6000));
        let armoured: Vec<u8> = noise(6000, 3)
            .iter()
            .map(|b| {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                    [usize::from(*b % 64)]
            })
            .collect();
        let a = sample_bytes(&armoured);
        assert!(matches!(
            assess("txt", Some(&plain), &a),
            Some(ContentEvidence::EntropyRise { .. })
        ));
    }

    #[test]
    fn ordinary_edits_give_no_evidence() {
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpg.extend(noise(8000, 1));
        let mut edited = vec![0xFF, 0xD8, 0xFF, 0xE1];
        edited.extend(noise(9000, 2));
        assert_eq!(
            assess("jpg", Some(&sample_bytes(&jpg)), &sample_bytes(&edited)),
            None,
            "a re-encoded photo stays a JPEG"
        );
        let a = sample_bytes(&text(3000));
        let b = sample_bytes(&text(3500));
        assert_eq!(assess("txt", Some(&a), &b), None);
        assert_eq!(assess("txt", None, &b), None);
        assert_eq!(assess("locked", None, &sample_bytes(&noise(5000, 9))), None);
        assert_eq!(assess("pdf", None, &sample_bytes(b"short")), None);
    }

    #[test]
    fn reader_sampling_is_bounded_and_matches_buffer_sampling() {
        /// Counts the bytes actually read.
        struct Counting<'a> {
            inner: std::io::Cursor<&'a Vec<u8>>,
            read: usize,
        }
        impl Read for Counting<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.inner.read(buf)?;
                self.read += n;
                Ok(n)
            }
        }
        impl Seek for Counting<'_> {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let data = noise(1_000_000, 5);
        let mut cur = Counting {
            inner: std::io::Cursor::new(&data),
            read: 0,
        };
        let s = sample_reader(&mut cur, data.len() as u64).unwrap();
        let b = sample_bytes(&data);
        assert_eq!(s.magic, b.magic);
        assert!(s.entropy.bits() > 7.9 && b.entropy.bits() > 7.9);
        assert_eq!(
            cur.read, MAX_SAMPLE_BYTES,
            "head + middle block + tail block only"
        );
        let small = b"%PDF-1.4 tiny".to_vec();
        let mut cur = std::io::Cursor::new(&small);
        assert_eq!(
            sample_reader(&mut cur, small.len() as u64).unwrap(),
            sample_bytes(&small)
        );
    }
}
