// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The format-independent groups: `general`, `histogram`, `byteentropy` and `strings`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use av_core::Budget;
use regex::bytes::RegexSet;

use super::FeatureError;
use super::numeric::{log2_f32, log2_f64, np_sum_f32, np_sum_f64, py_div, py_entropy};
use super::raw::{General, Strings};
use super::thrember_tables::STRING_REGEXES;

/// How many strings / windows are processed between two deadline checks.
const CHECK_EVERY: usize = 4096;

pub(crate) fn general(data: &[u8], is_pe: bool) -> General {
    let byte = |i: usize| data.get(i).copied().unwrap_or(0);
    General {
        size: data.len() as u64,
        entropy: py_entropy(data),
        is_pe: u8::from(is_pe),
        start_bytes: [byte(0), byte(1), byte(2), byte(3)],
    }
}

pub(crate) fn histogram(data: &[u8]) -> Vec<u64> {
    let mut counts = vec![0u64; 256];
    for &b in data {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c = c.saturating_add(1);
        }
    }
    counts
}

const WINDOW: usize = 2048;
const STEP: usize = 1024;

/// `_entropy_bin_counts`: the entropy bin (0..=15) of a block's 16-bin coarse histogram.
fn entropy_bin(c: &[u64; 16]) -> usize {
    let mut terms: Vec<f32> = Vec::with_capacity(16);
    for &n in c {
        if n != 0 {
            // `c.astype(np.float32) / self.window` (a weak Python int: float32 arithmetic).
            #[allow(clippy::cast_precision_loss)]
            let p = n as f32 / WINDOW as f32;
            terms.push(-p * log2_f32(p));
        }
    }
    let h = np_sum_f32(&terms) * 2.0;
    let hbin = h * 2.0;
    // `int(H * 2)` truncates toward zero; entropy 8.0 maps to bin 15.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bin = hbin as usize;
    bin.min(15)
}

pub(crate) fn byteentropy(data: &[u8], budget: &Budget) -> Result<Vec<u64>, FeatureError> {
    let mut out = vec![0u64; 256];
    let mut add = |c: &[u64; 16]| {
        let row = entropy_bin(c).saturating_mul(16);
        for (i, n) in c.iter().enumerate() {
            if let Some(slot) = out.get_mut(row.saturating_add(i)) {
                *slot = slot.saturating_add(*n);
            }
        }
    };
    if data.len() < WINDOW {
        let mut c = [0u64; 16];
        coarse(data, &mut c);
        add(&c);
        return Ok(out);
    }
    // Windows start at 0, STEP, 2*STEP, ... while a whole window fits; each is the sum of two
    // consecutive STEP-sized chunks.
    let mut prev = [0u64; 16];
    let mut chunks = data.chunks_exact(STEP);
    if let Some(first) = chunks.next() {
        coarse(first, &mut prev);
    }
    for (i, chunk) in chunks.enumerate() {
        if i % CHECK_EVERY == 0 {
            budget.check_deadline()?;
        }
        let mut cur = [0u64; 16];
        coarse(chunk, &mut cur);
        let mut window = prev;
        for (w, c) in window.iter_mut().zip(cur.iter()) {
            *w = w.saturating_add(*c);
        }
        add(&window);
        prev = cur;
    }
    Ok(out)
}

fn coarse(block: &[u8], c: &mut [u64; 16]) {
    for &b in block {
        if let Some(slot) = c.get_mut(usize::from(b >> 4)) {
            *slot = slot.saturating_add(1);
        }
    }
}

fn regex_set() -> Option<&'static (RegexSet, Vec<&'static str>)> {
    static SET: OnceLock<Option<(RegexSet, Vec<&'static str>)>> = OnceLock::new();
    SET.get_or_init(|| {
        let patterns = STRING_REGEXES.iter().map(|(_, p)| format!("(?-u){p}"));
        let set = RegexSet::new(patterns).ok()?;
        Some((set, STRING_REGEXES.iter().map(|(k, _)| *k).collect()))
    })
    .as_ref()
}

/// Maximal runs of at least five bytes in `0x20..=0x7f` (`re.findall(b"[\x20-\x7f]{5,}")`).
fn printable_runs(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split(|b| !(0x20..=0x7f).contains(b))
        .filter(|run| run.len() >= 5)
}

pub(crate) fn strings(data: &[u8], budget: &Budget) -> Result<Strings, FeatureError> {
    let (set, keys) = regex_set().ok_or(FeatureError::Internal("string regexes"))?;
    let mut dist = [0u64; 96];
    let mut numstrings = 0u64;
    let mut total = 0u64;
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut per_key = vec![0u64; keys.len()];
    for (i, run) in printable_runs(data).enumerate() {
        if i % CHECK_EVERY == 0 {
            budget.check_deadline()?;
        }
        numstrings = numstrings.saturating_add(1);
        total = total.saturating_add(run.len() as u64);
        for &b in run {
            if let Some(slot) = dist.get_mut(usize::from(b.saturating_sub(0x20))) {
                *slot = slot.saturating_add(1);
            }
        }
        for m in set.matches(run).iter() {
            if let Some(slot) = per_key.get_mut(m) {
                *slot = slot.saturating_add(1);
            }
        }
    }
    for (key, n) in keys.iter().zip(per_key) {
        if n > 0 {
            counts.insert((*key).to_owned(), n);
        }
    }
    let (avlength, entropy) = if numstrings > 0 {
        // `p = c.astype(np.float32) / csum` with `csum` a NumPy int64 scalar: float64 under
        // NumPy 2 promotion rules (see D-121 for the float32 lines in EMBER2024).
        let csum = total as f64;
        let terms: Vec<f64> = dist
            .iter()
            .filter(|n| **n != 0)
            .map(|n| {
                #[allow(clippy::cast_precision_loss)]
                let p = f64::from(*n as f32) / csum;
                -p * log2_f64(p)
            })
            .collect();
        (py_div(total, numstrings), np_sum_f64(&terms))
    } else {
        (0.0, 0.0)
    };
    Ok(Strings {
        numstrings,
        avlength,
        printabledist: dist.to_vec(),
        printables: total,
        entropy,
        string_counts: counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_are_maximal_and_at_least_five() {
        let runs: Vec<&[u8]> = printable_runs(b"abcd\0abcde\x7f!\x01xy\x80hello world").collect();
        assert_eq!(runs, vec![&b"abcde\x7f!"[..], &b"hello world"[..]]);
    }

    #[test]
    fn regexes_compile() {
        assert!(regex_set().is_some());
    }
}
